# Changelog

All notable changes to this project are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **The practices of the [OpenSSF](https://openssf.org/).** Its Scorecard runs every
  week and shows what it finds under *Security, Code scanning*. `SECURITY.md` says by
  when a report is answered, and GitHub's form for a private report is switched on.
- Fuzz tests for `activity`, `exposure`, `indicator`, `injection`, `intel`, `intent`, `inventory`,
  `nametime`, `parse`, `sift`, `structured`, `vars` and `weblog`, and for how `command` merges the
  places of a secret. Each states what holds for any input: no line hides another, what is written
  in one way is read as in another, and a run ends.

### Changed

- gomount is v0.7.0. Files of an NTFS volume that Windows compressed or packed are read whole; they
  were empty or zeros. `volume` no longer reads NTFS a second time with go-ntfs.
- A folder of an image that can be read in part is read as far as it can be, and is among the
  skipped.

### Fixed

- Commands that a shell script held and the trace did not show: one after a line that names a
  here-document in quotes or in a comment, one after a here-document whose word holds a hyphen, the
  last line when it ends in a backslash or a caret, one in process substitution or in `coproc`, one
  after a redirection, and one whose name stands in quotes.
- Tools that were none: the user of `sudo -u` and `doas -u`, the signal of `timeout -s`, the
  password of `sshpass -p`, the file of `xargs -a` and of `proxychains -f`, `null` of
  `&>/dev/null`, a label of `case` and the name of a function.
- PowerShell and cmd.exe: a native command after a comment on its line, one after a string that
  ends in `@`, the command after `else`, and one written with carets.
- A file without an extension that opens with `#!/usr/bin/env bash` is a script.
- JSON: a key that stands twice in an object hid its first value, the command in it too.
- HTML and XML: an address in angle brackets and the address of an external entity were lost.
- An `EXECVE` record of auditd gives an argument whole that the kernel wrote in pieces.
- The line of a command in an encoded payload is not taken for a line of the file.
- A web-server log stays a log with a request of the greatest length a server takes in it, 256 KiB
  as it is logged. One such request hid every other. A user name that holds a time forges none.
- A file belongs to the intent of the folder nearest to it: in `i1/i2/run.sh` it was `i1`.
- Each user agent of a line of commands is an indicator, not the last alone.
- Two injected codes that begin alike for 4 KiB are two, and lines before a code do not hide it.
- A folder of an image that names one above it is searched once.
- Files of a few hundred bytes to 200 KB that held a run for seconds to minutes, or filled up to
  2.2 GiB of memory: `find -exec` nested 80 times, a long value that a script names thousands of
  times, a request that names `WScript.Shell`, one letter outside ASCII in a file, a password tried
  for thousands of accounts, and a watchlist of thousands. The time grows with their size now.

## [0.8.0] - 2026-12-26

### Added

- `docs/trace-loop.png` and `README.md` show how slopMop traces evidence from an agent's files.
- `docs/05-Build.md` holds the section `Build` that `README.md` held.
- `report` saves `knowledge.db`, the SQLite database of the run: a row for every file, for every
  intent with its number, its task and the frameworks whose form its identifier has, for every
  indicator of every file and for every value the exposure read. The same evidence gives the
  same file, byte for byte. The output schema sets out its tables in section 8.
- `internal/store`, which keeps what a run reads in that database: it takes the rows of a file
  as the file is read, reads them back by file, by type and by value, and packs the database
  into the saved file. It depends on `modernc.org/sqlite`, SQLite as Go code, which the cross
  build and `CGO_ENABLED=0` keep.
- Rule 9 of `AGENTS.md`: a run opens what it needs when it needs it, and keeps what it reads in
  its database.

### Changed

- `report` holds one file at a time for each processor and not the text of every file. A file
  is read, analysed and let go of in one visit; its indicators and the values the exposure
  found go to the database, and a step that needs a file again opens it again: one log at a
  time to tie its requests, and the files a quoted line stands in. The findings of the
  indicators are written from the database and never held as a list. The same holds for the
  evidence of every framework, since all of it is read by one path.
- Every saved file of before is the same, byte for byte, on the fixtures and on synthetic
  folders of 264 MiB and of 790 MiB. On four processors the folder of 264 MiB peaks at
  1,473 MiB of memory where it peaked at 1,669 MiB, and the folder of 790 MiB at 1,674 MiB
  where it peaked at 3,658 MiB: the peak follows the files that are read at once, 30 MiB each
  here, and no longer the size of the folder. The run takes about a third longer, 56 seconds
  for 42 and 153 for 114: what a file holds is read back from the database, and a log is
  opened again to tie its requests.
- `inventory` gives a `Source`: `Each` hands each file over once with its text, and `Text`
  opens a file again, out of the 128 MiB of text a source holds at most. `trace.Read` reads one
  file by itself and `trace.Assemble` places the readings; a reading holds no part of its text.
- The binary is 19 MiB where it was 12 MiB.
- The summary line that names the saved files names `knowledge.db` last.
- `README.md` opens with what slopMop is, and sets out in the sections `Offered outputs` and
  `Currently traced` the questions a report answers and the evidence it reads.
- `README.md` lists its documents under the banner, among them the research folder of ARTEX, of
  Cairn, of Decepticon and of NemesIIS. It says in `Why slopMop` where the research is, and
  names what is covered under `AI Harnesses and campaigns covered`.
- The section `Use` of `README.md` is `Quick start`. It shows two commands, one that reads a
  folder of an image and one that reads a folder, each with `-start` and `-outdir`, and a
  picture of the HTML report, `docs/report-html.png`, where it showed the printed report.
- CI calls the reusable workflows of [BalrogsGate](https://github.com/Get-Sybers/BalrogsGate) at one
  release and runs the checks of `make conform` through them. New among its checks are the tests
  on Linux for arm64, the linters of the scripts and of the workflows, the style, the internal
  links and the spelling of the documentation, and gitleaks over the whole history.
  `docs/04-Conformance.md` describes the jobs.
- `.github/workflows/update.yml` moves the hooks and the `go` directive to their newest versions
  every week, in one pull request.
- A pin of BalrogsGate that falls behind its latest release fails in CI. Dependabot looks for that
  release every day, and takes it and the modules of Get-Sybers without the seven days it waits
  with every other release.
- gomount is v0.6.1, where it was v0.4.1.
- `scripts/structlint.sh` passes an assertion library that `go.mod` names as `// indirect`: a
  dependency of slopMop tests with it, and slopMop does not.
- `scripts/mitre.py` is run with `python3`, as its help says. It had a shebang and no mode to run.

### Fixed

- Ten rows of tables in `docs/research` lost a part of what they hold when they were shown,
  behind a `|` that was not escaped or in a cell too many, and an eleventh had its last cells one
  column to the left. Each has the columns of its table.

### Removed

- `README.md` holds no table of the sections of the report and none of the commands. The command
  grammar holds both.

## [0.7.0] - 2026-12-17

### Added

- `README.md` lists what slopmop covers: ARTEX, Cairn, and a campaign that exploits
  CVE-2026-142748 (NemesIIS).
- The code a request injects into a page the server compiles is read, as the exploit of
  CVE-2026-142748 (NemesIIS) writes it. `internal/injection` reads it from a path by
  `injections.json`: a path where a quotation mark, a comma, a whole number and a closing
  bracket end the name the server writes into a line directive, and a line separator follows.
  The code is the statements between that opening and the line that takes up the rest of the
  path, without the lines that hold it in place, such as `#If P=0`, `End Sub`,
  `Shared Sub New` and `Sub R(__ctrl)`. It is written readable, a line separator as `; `, a
  curly quotation mark as `"`, in the path of a W3C log `+` as a space, and each slash as the
  backslash the server compiles.
- The commands injected code starts are traced. What code hands to `Process.Start`,
  `ProcessStartInfo` or `Shell`, to `Run` or `Exec` of `WScript.Shell`, or sets as `FileName`
  and `Arguments`, is read as far as the code writes it: a string literal, a character by its
  number, a name given a value by an earlier statement, and those joined. The command lines
  are parsed as the commands of a script: their tools join those of the log, stand on the line
  of the request and are dated by it, and an encoded command of PowerShell is decoded.
- What injected code takes from the request is named, since no log holds it. A part of a
  command line stands as `{header:X-Cmd}`, a command line that comes whole from the request
  is listed as `fed by`, with where it comes from, and each field the code reads is listed as
  `reads`: a header, a cookie, a server variable, a field of the form or the query, the user
  agent or the body.
- A request that injects code is written with its target readable, so the activities are read on
  its line as on a line of a script: `Process.Start(` shows `ProcessStart`, `reg query`
  `RegistryQuery` and `certutil -urlcache` `FileDownload`, each at the time of the request.
- `docs/research/nemesiis/injected-code.md` records how injected code is written: the shape
  the flaw forces on it, how the published requests write a command, and what the log and the
  compiled page hold of it. `docs/research/nemesiis/cited-resources.md` logs each source it
  cites: the address, the day it was posted, the day it was read and the SHA-256 of what the
  address returned, or the commit of a repository.
- The compiled page is traced to the request. The generated source, the preservation file and
  the assembly that ASP.NET leaves under `Temporary ASP.NET Files` each hold the path of the
  page, and with it the code: in `#ExternalSource`, in `virtualPath` and as a user string. A file
  that holds the code a request carries is tied to that request, shows the commands the code
  starts at the time of the file, and shows them where no log holds the request. `formats.json`
  reads `.compiled` as XML.
- `inventory` reads from a binary of 4 MiB or less the UTF-16 strings that hold a mark of
  `injections.json`, a user string of a .NET assembly by its length; `evidence.File.Strings`
  holds them.
- A file a command of injected code writes is tied to the request that wrote it and is an output
  of the log, and the request that reads it back is tied to it, whether it asks for the file or
  carries code that names it.
- A finding for each injected code, in the group `injected` of the Findings and in the saved
  findings: the code, how many requests carry it, the commands it starts, who sent it, the pages
  it has the server compile, the files that hold it, the files its commands wrote and the
  requests that read them back. The same code sent at several component folders, or with a
  token before its opening that changes with each request, is one finding.
  It is `medium` at least and has the tactics and techniques of what it starts and shows. The
  summary has the row `injected` where a run reads any.
- The `finding` class has the columns `code` and `requests`.
- Activities: `CodeInjectionRequest` (`T1190`), a request whose target holds injected code, with
  the page it has the server compile as its subject; and `MachineKeyRead` (`T1552.001`,
  `T1552.002`), a read of the machine keys of ASP.NET with `appcmd`, `findstr`, `aspnet_regiis`,
  `reg query` or in code, among it the field `s_autogenKeys`. The impact "Code injected into a
  web server" and the action "Fix the server and rotate its machine keys" follow them.
  `ProcessStart` reads `Process.Start(` and a `Run` or an `Exec` of
  `CreateObject("WScript.Shell")`.
- A log keeps 4,096 different codes. `report` prints and saves its output for a log whose
  requests inject more, then fails and names each such log.
- The error log of HTTP.sys, `HTTPERR`, is read by its requests. `internal/weblog` reads it with
  a `#Fields:` directive, `cs-uri` as the target and `s-reason` as the reason, and with none, by
  the place of its twelve fields, or of thirteen or fourteen as a later server writes them. Its
  format is `httperr`, and a request of it is written with its reason after its status, as
  `400:URL`.
- `reasons.json` lists the reasons by which HTTP.sys says it answered a request itself: a parse
  error, a limit, a service that is unavailable and a timer that ran out before a worker took
  the request. A request with such a reason was read by no application. Any other reason, as
  `Connection_Abandoned_By_AppPool`, is no refusal.
- A request HTTP.sys refused that carries injected code is an attempt. It shows
  `RefusedInjectionRequest` (`T1190`) and no other activity, its code is listed and counted as
  refused with the reason, and its commands are no tools of the log, date no tactic and tie no
  file. Its opening is read as the client sent it, the line break as `%E2%80%A8`, `%u2028` or
  `%0A`. An activity can be marked `refused` in `activities.json`: it is read on the requests a
  server refused, and no other activity is.
- The `finding` class has the column `refused`: how many of the requests that carry a code
  HTTP.sys refused. Code that was refused each time, and that no file holds, has no tactic and
  is `low`. The summary counts the refused requests, and the impact "Injection attempts
  refused" and the action "Follow the clients of the refused attempts" follow them.
- The fixture `nemesiis` holds an error log with the fields of Windows Server 2025: a
  connection that timed out, four requests HTTP.sys refused and one a worker process abandoned.
- The fixture `nemesiis`: an IIS log of requests that inject code, each in the lines the
  research sets out, the generated source, the preservation file and a file of the shape of an
  assembly that hold the code of one of them, and two files a command wrote. Its codes are a
  marker, a marker joined of pieces, programs started by name, a command taken from a field of
  the form with its output kept in a file and read back, a command taken from a header, the
  generated keys read from their field, and commands joined of pieces and of characters by
  number. `scripts/nemesiis.py` writes it. No request of it works as written.
- The research on NemesIIS states the forms of a compiled page's files, read in the .NET
  Framework's reference source, and what slopMop reads of each.

## [0.7.0-alpha] - 2026-12-17

### Added

- `AGENTS.md` states four rules. slopMop follows what a framework leaves behind, the scripts, the
  outputs and quirks such as an intent identifier, and no change adds a reader of an event log,
  an audit trail or the record of a sensor; a web-server log is the one exception. A framework is
  read from where an investigator stands: Cairn runs on the attacker's own infrastructure, so
  only what a worker left on the victim and what the web-server log records is an input. slopMop
  traces and raises no alert. A web-server log takes the time of each entry, never that of its
  file, and everything else that is a file takes the time of the file.
- A web-server log is read by its requests. `internal/weblog` reads the W3C extended format of
  IIS and the common and combined formats of httpd and nginx, decodes each request once and
  writes it on one line: its time in UTC, the client, the method, the status and the target. A
  text is a log only when every line of it is a request, a directive of the W3C format or empty,
  with a last line cut short allowed; any other text is read as the text it is.
- A finding of a log quotes the request and names its client in the column `ip`. A log exposes
  nothing and names no target. Only the requests of a client that shows something are read for
  indicators, so the address of a visitor, what it asked for and what it says of itself are
  none. The user agent of a request that is read is a `UserAgent` indicator, cut to 200 bytes.
- A known tool is named by the user agent it sends by default. `tools.json` gives under `agents`
  the texts of the scripting engine of Nmap, ffuf, sqlmap, Hydra, gobuster, wfuzz, WhatWeb,
  WPScan and the page fetch of Claude Code, each read in the source of the tool at a stated tag.
  An agent is in lower case, holds no control character and is given once.
- Activities of a request of a log: `WordlistScan` (`T1595.003`), thirty paths one client misses
  within ten minutes of the clock; `ServiceProbe` (`T1595`), the service probe of Nmap;
  `PathTraversalRequest` and `SqlInjectionRequest` (`T1190`), a traversal of two steps or more
  and the shapes of an injected query that sqlmap writes. A command that a parameter of a request
  carries shows the activity it shows in a script.
- Activities of the files a worker leaves on a victim: `WebShellUpload`, `WebShellCommand` and
  `WebShellPolyglot` (`T1505.003`), `PythonStartupHook` (`T1546.018`) in `sitecustomize.py` and
  `usercustomize.py`, `EncodedScriptLoader` (`T1059.007`, `T1027.013`) and `CronTableEntry`
  (`T1053.003`) in the crontab of an account. `ReverseShell` reads the forms of Python, on one
  line and split over the lines of a text that starts an interactive shell.
- An activity can declare `file`, an expression the path of a file must match for its `paths`
  to count, and `activity.ReadFile` takes the path. A spread can name a window of time with a
  third group, `in`.
- A Base64 literal handed to `atob` is decoded, and the code it carries is read as the other
  encoded payloads are.
- The form of an intent identifier names the frameworks that write it so. `paths.json` gives
  under `forms` the form of ARTEX, a counter with no padding, and of Cairn, a counter padded to
  three digits: `i7` has the form of ARTEX, `i014` of Cairn and `i292` of both. `intents.csv`
  has the column `form`, and the timeline heads the block of an intent with it.
- The tactic Reconnaissance, `TA0043`, with the impact "Targets scanned" and the action "Review
  what the scan found". The impact "Public-facing application attacked" and the action "Fix the
  attacked application" follow a traversal or an injected query in a log.
- A log yields up to 1,000,000 requests. `report` prints and saves its output for a log that
  holds more, then fails and names each such log.
- A request of a web-server log is tied in the trace to the file among the evidence it uses.
  Its path, or a value of its query that is a path, names the file, and one of the two shows
  something: the request by an activity, or the file by an activity, a known tool, a watchlist
  match or an intent in its path. A tie holds the time the log gives the request, its client and
  the variables it sets that the file reads. `internal/vars/fields.json` says how a script reads a
  field of a query by its name, `$_GET['name']` and `$_REQUEST['name']` of PHP.
- `trace.json` has the columns `asks`, the files the requests of a log use, and `asked`,
  `asked_from`, `asked_to` and `requests`, the requests that use a file. `intents.csv` has
  `asked`, `asked_from` and `asked_to`, and the block of an intent or of a period in the timeline
  has the line `asked for`.
- A web-server log takes the time of each of its requests and none from its file; every other
  file takes the time of the file. The `first` and `last` of a finding and the `time` of each
  line of its evidence are those of the requests, the timeline places each activity and each
  known tool of a log at the times of its requests, and the log stands in `trace.json` at the
  time of its first request. What no request dates has no time.
- With `-start` or `-stop`, a web-server log is in the window by the times of its requests. A log
  is read whatever the time of its file, after the first 64 KiB of a file outside the window say
  that it is one, and its requests outside the window, or with no time, are not read. The summary
  counts them in the row `requests left out`.
- The fixture `weblog`: an nginx log and an IIS log of a server that one client scanned.
- The Cairn research is rebuilt from what a victim holds: each statement of
  `docs/research/cairn/` is read again at its publisher or in the source of Cairn and of each
  tool at a stated commit, carries its standing, and says what slopMop reads of it.

### Changed

- The release workflow publishes a pre-release from the branch named after it. A version of
  `CHANGELOG.md` may carry a pre-release, `## [0.7.0-alpha]` or `## [0.7.0-alpha.2]`; the branch
  `v0.7.0-alpha` publishes those two and no other version, marked as a pre-release and never as
  the latest release. `main` publishes a release, `X.Y.Z`, as before, and no pre-release.
- No function is named `Detect`, and no sentence says that slopMop detects: it traces and names.
  `activity.Table.Read`, `ReadFile` and `ReadLines` return the activities a text shows,
  `weblog.IsLog` says whether a text is a web-server log, `nametime.Read` reads the time in a file
  name and `structured.Table.Classify` names the format of a file. `AGENTS.md` takes `Detect` off
  the names a function may have.
- A scanner of the web is of Reconnaissance by its name. `tactics.json` files `nikto`, `nuclei`,
  `wpscan` and `dalfox` under `T1595.002`, and `gobuster`, `dirb`, `ffuf`, `feroxbuster`, `wfuzz`,
  `dirsearch` and `kiterunner` under `T1595.003`; they were of Discovery.
- The timeline names an intent `i<number>` of any framework, where it named an ARTEX intent.
- The research documents of ARTEX, Decepticon and NemesIIS state what slopMop reads as its
  tables stand.
- `docs/03-Architecture.md` has the section 10, "Web-server logs"; the sections after it are
  numbered one higher.

### Fixed

- A web-server log is no longer read as free text. The `#Fields:` line of an IIS log showed
  `AccountDiscovery` and exposed a user name, and the address of every visitor of a log was an
  indicator and was listed as exposed.

## [0.6.6] - 2026-12-17

### Added

- A known tool is named by the addresses that sign its files. `internal/tooling/tools.json`
  lists 33 tools with the addresses their binaries and sources carry as their maker's, the
  identifier ATT&CK gives each it lists among its software, and the command `tactics.json`
  files each under. 25 are made to attack: mimikatz, kekeo, Responder, Impacket, NetExec,
  CrackMapExec, BloodHound.py, ROADtools, pypykatz, lsassy, msldap, aiosmb, minikerberos,
  Medusa, Hydra, SMBMap, enum4linux, theHarvester, Evil-WinRM, Coercer, mitm6, ldapdomaindump,
  pywerview, bbot and sqlmap. 8 are grey, made for administrators and used by attackers too:
  Nmap, Wget, OpenLDAP, AdFind, PingCastle, iodine, chisel and Frida.
- A file that holds such an address is of the tool: a binary dropped on a host, renamed or
  not, a script that is the tool, such as `Invoke-Mimikatz.ps1`, and what the tool printed.
  The bytes of a binary and of a file over 64 MiB are searched for the addresses, as ASCII and
  as UTF-16, in the one pass that reads them. An address that two tools share names the one the
  other addresses of the file point to, then the one the file names.
- An output a tool printed records that the tool ran: its command joins those of the file, and
  its tactics follow. The banner of mimikatz shows `T1003`, and that of Responder `T1557.001`.
- A finding for each known tool: its files, the lines that hold its addresses, `attack` or
  `grey` in the new column `tool` of the findings, and its identifier among the software of
  ATT&CK. The readout lists the tools under Findings, the summary counts them, and the new
  column `known` of `files.csv` names those of each file.
- `tactics.json` files `kekeo` under `T1558` and `responder` under `T1557.001`.
- `tactics.json` names `katana`, `dalfox` and `bbot` under Discovery and `telnet` under
  `T1046`. Source: Exaforce, "Inside ARTEX: a technical teardown of an AI pentest tool",
  26 November 2026.
- `tactics.json` names `kiterunner` under Discovery and `jwt_tool` under CredentialAccess.
  Source: the same article.
- `tools.json` names bbot (Black Lantern Security), chisel (grey), Frida (grey) and sqlmap by
  the addresses that sign their files. Source: each project's public repository.
- `indicators.json` extracts `UserAgent` product tokens where a user agent stands: after
  `User-Agent:` in headers, after `-A` in curl, after `--user-agent` in tool options, and in
  the `userAgent` field of CloudTrail records. A `value_group` field on an indicator entry
  selects a capture group as the value, so the pattern includes context for sift and the
  value holds the product token alone. Source: ARTEX and ThreatDefence user-agent feeds.
- `activities.json` names `BbotPassiveRecon` (T1018), `BbotActiveScan` (T1046),
  `NucleiVulnerabilityScan` (T1046) and `ApiEndpointHarvest` (T1046). Each extracts the
  target, scan name and preset or severity from the command line. Source: ARTEX skill
  definitions for bbot-recon, nuclei-scan and api-recon.
- The fixture `tooling`: what an agent left on a Windows host and a Linux host it reached.
- `-m <image>` reads the folder from a disk image or from the archive of a UAC collection, through
  [gomount](https://github.com/Get-Sybers/gomount) 0.4.1, in the process of the run: the image is
  opened read-only, nothing is mounted and no privilege is asked for. Every other option,
  the verb and the sections are as they were. E01, raw, VMDK, VHDX, VHD, QCOW2, VDI, DMG and
  sparse images are read, with NTFS, ext2 to ext4, XFS, vfat, APFS and HFS+ in their partitions,
  LVM2 volume groups and APFS containers.
- With `-m`, `-inputdir` names the folder in the image, from the root of a volume and without
  regard to case. A part of it may hold `*`, `?` and `[...]`, `**` stands for any number of
  folders, and a volume and a colon before it keep the run to that volume:
  `/Users/*/Downloads`, `p2:/tmp`. The folder is read from every volume that holds it, and a
  file outside it is not opened.
- A file of an image has the times its volume keeps. The new columns `changed` and `accessed`
  of `files.csv` hold when its record was last changed and when it was last read, and `image`,
  `volume` and `record` where it lies: the image, the place of the volume, and the inode or the
  record of the master file table. `path` is its path in the volume.
- A file that was made on its volume after it was last modified was brought there. The timeline
  and a window of time place it when it was made there, and an intent takes the creation time
  of a file of an image whether it is before the last change or after it.
- The summary of a run on an image has the row `volumes`: the volumes that were read, and each
  volume with its file system or with why it was not read. A volume whose file system is known
  and cannot be read fails the command after the report of the rest is printed and saved.
- `internal/volume`, which resolves the volumes of an image over the packages of gomount, and the
  image fixtures: `linux.img.gz`, an ext4 volume, and `windows.img.gz`, an NTFS volume, which
  `scripts/image.sh` builds, and `lvm.img.gz`, the volume group of gomount's own fixtures.
- Research under `docs/research/`, read from the repositories of the frameworks and from the
  reports of incident responders, each claim with its source and its standing. `cairn`, `artex`
  and `decepticon` hold what each framework is built to make its workers do to a target, the
  tools it ships with their arguments, the incidents it is reported in and their published
  indicators. `nemesiis` holds what responders published about the December 2026 campaign
  against IIS: what it leaves on a server, what outlasts the fix, the formats that carry the
  evidence, and what the Velociraptor artifacts for it collect from a host. `artex` holds also
  the published cases of an intent identifier in a name the agent made. Each says what the
  tables of slopMop read of it now.
- `docs/research/research-rules.md`: the rules and the proforma of a research document. An entry
  begins from what a victim sees and ties it back to the action in the attacker's framework that
  caused it, with why, whether the victim can see it, when it holds and how strong a sign it is.
  It sets out how a document is made and checked and the faults a check looks for, and
  `AGENTS.md` names it as the file to read before a research document is changed. Each folder
  holds a `trace-back.md` written to it.
- `docs/research/Template/`: the files a folder of research holds, and the rules that go with
  them. `framework.md` holds the machine from the attacker's side and the host that runs it,
  `indicators.md` what the victim sees tied back to its cause, `incidents.md` the evidence that
  incident reports note, `tools.md` each tool the framework ships, prescribes or has built in,
  `cited-resources.md` a rolling log of every source cited with a summary of at most two
  sentences, and `report-<date-posted>-<source>.md` what one published source states. A folder
  made from it holds no `trace-back.md`, and names no source that was not read.
- `make researchlint`, part of `make conform`: `scripts/researchlint.sh` holds each folder under
  `docs/research/` to the template, and `make researchlint-test` is its own test. The four
  folders older than the template are read only when named.

### Changed

- The module has a dependency: gomount, and through it go-ntfs and go-ewf of Velocidex. The
  packages of gomount that mount, and go-fuse with them, are not linked, and the build stays
  `CGO_ENABLED=0` on every platform `make cross` builds for. gomount is under the MIT licence
  from 0.4.1 on, which is the version the module requires.
- `files.csv` has five more columns, which are empty for a file of a folder.
- An address that signs a known tool names no account of anyone the attacker reached. It is no
  indicator, no exposure and no target, and shows no discovery of an email account, and what
  else the line it stands on names, a blog or a site, is no indicator either. The address in the
  banner of mimikatz, `benjamin@gentilkiwi.com`, was an exposed email address and showed
  `T1087.003`.
- A name SSH writes as an address, `chacha20-poly1305@openssh.com` in the output of `ssh -v`,
  is no address and no indicator, nor is its domain. `tools.json` lists the names of that form
  that OpenSSH uses.
- `.gitignore` keeps out of the tree what a run saves, `slopmop-*/`; evidence: disk images,
  memory, captures and folders of cases; secrets and per-user settings; and what
  `scripts/mitre.py` reads and runs with.

### Fixed

- A file of an NTFS volume that its folder names and whose record of the master file table
  cannot be read was left out without a word: a volume damaged so gave the report of what was
  left, `NOTHING FOUND` where nothing was, and exit code 0. The file is now listed with the note
  `unreadable`, a folder so named is one of the folders not read, the row `volumes` of the
  summary says how many such entries a volume has, and the command fails with exit code 1 after
  the report is printed and saved. `internal/volume` reads the index of each folder with
  go-ntfs, which the module now names as a dependency of its own; gomount brought it already.
- The structural lint sorts in byte order whatever the locale of the host. Under `en_AU.UTF-8`
  its own test, `make structlint-test`, failed.
- The module needs Go 1.27.5, which fixes GO-2026-7038: a crafted input made `encoding/json` build
  a great many errors while decoding, and use processor time and memory out of proportion to its
  size. slopMop decodes the watchlist of `-intelfile` with it.

## [0.6.5] - 2026-11-19

### Added

- A command of Discovery shows its technique. The techniques, their commands and the flags that
  tell them apart are those of the detection analytics ATT&CK 20.1 gives for the 49 techniques
  of Discovery, and each of the 49 is found by a command.
- A command the analytics name alone is filed under every technique they give it, and every
  use of it shows them. `tactics.json` files 200 commands of Discovery under 42 techniques:
  `whoami` is `T1033`, `systeminfo`, `uname` and `hostname` `T1082`, `ipconfig`, `ifconfig` and
  `route` `T1016`, `ps` `T1057`, `nmap` `T1046`, `date` `T1124`, `cat` and `less` `T1654`,
  `sleep` `T1497.003`, `dmidecode` `T1497.001`, and a cmdlet of Active Directory, Entra ID or
  Azure the technique of what it lists. The timeline has a row for each technique where it
  listed the command as a tool, and the mitigations address it. The table files 407 of its 579
  commands, under 106 techniques.
- A command stands under several techniques. 22 commands of Discovery do: `ping`, `tracert`
  and `traceroute` are `T1016.001` and `T1018`, `curl` `T1016.001` and `T1046`, `netstat`
  `T1018` and `T1049`, `id` `T1033`, `T1069`, `T1069.001` and `T1087.001`, `tasklist` `T1057`,
  `T1518.001` and `T1518.002`, `ls` and `find` `T1083` and `T1518.002`, `grep` `T1518.002` and
  `T1654`, and `lscpu` `T1082`, `T1497` and `T1497.001`. `tactics.json` lists a command under
  each of its techniques: once under a technique, and under no technique in one tactic at
  most and in none that files it under one.
- A command stands in several tactics. `nc`, `ncat` and `netcat` are tools of Exfiltration and
  `T1046` of Discovery, and `powershell`, `pwsh` and `cmd` are of Execution and `T1217` of
  Discovery.
- 98 commands are new to the table, all of Discovery: `curl`, `wget`, `tracert`, `vmkping` and
  `scutil`, `cat`, `less` and `grep`, `date`, `sleep`, `usleep`, `Start-Sleep` and `time.sleep`,
  `systemctl`, `launchctl`, `mdfind`, `system_profiler`, `systemsetup`, `sysctl`, `dscl`,
  `dscacheutil`, `osascript`, `pfctl`, `fs_usage`, `parted`, `mount_smbfs`, `nmblookup`,
  `tcpdump`, `tshark` and `wireshark`, `top`, `htop`, `uptime`, `lscpu`, `lspci`, `dmidecode`,
  `dmesg`, `sw_vers`, `tree`, `groups`, `ioreg`, `timedatectl`, `hwclock`, `locale`,
  `gpresult`, `driverquery`, `lsmod`, `modinfo`, `kextstat`, `kextfind`, `journalctl`,
  `Get-TimeZone`, `Get-VM`, `Get-PSDrive`, `Get-DomainGPO`, `Get-DomainGPOLocalGroup`,
  `Get-ADDefaultDomainPasswordPolicy`, `Get-MsolPasswordPolicy`, `Get-OrganizationConfig`,
  `Get-GlobalAddressList`, `Get-MsolRoleMember`, `Get-RoleGroup`, `Get-Recipient`,
  `Get-Mailbox` and `Get-User`; `users`, `backup`, `zmap`, `naabu`, `unicornscan`, `hping3` and
  `roadrecon`; `Get-Package`, `Get-AppxPackage`, `Get-AddressList` and
  `Get-OfflineAddressBook`; and the cmdlets of Exchange, SharePoint, Teams, Entra ID and Azure
  that list groups, tenants and domains, `Get-DistributionGroup`, `Get-UnifiedGroup`,
  `Get-Team`, `Get-SPOSite`, `Get-MgOrganization` and `Get-AzTenant` among them. A script that
  runs one of them shows Discovery: `curl`, `wget` and `systemctl` had no tactic by their
  names.
- A command that a flag, a subcommand or a path makes a discovery is an activity, with its
  lines as evidence. `net user` is `LocalAccountEnumeration`, `T1087.001`, and
  `net user /domain` `DomainAccountEnumeration`, `T1087.002`. The 45 activities are
  `ApplicationWindowDiscovery` (`T1010`), `NetworkConfigurationDiscovery` (`T1016`),
  `InternetConnectionDiscovery` (`T1016.001`), `WifiDiscovery` (`T1016.002`),
  `RemoteSystemDiscovery` (`T1018`), `LoggedOnUserDiscovery` (`T1033`), `NetworkSniffing`
  (`T1040`), `NetworkServiceDiscovery` (`T1046`), `NetworkConnectionDiscovery` (`T1049`),
  `ProcessDiscovery` (`T1057`), `GroupEnumeration` (`T1069`), `LocalGroupEnumeration`
  (`T1069.001`),
  `DomainGroupEnumeration` (`T1069.002`), `CloudGroupEnumeration` (`T1069.003`),
  `SystemInformationDiscovery` (`T1082`), `FileAndDirectoryDiscovery` (`T1083`),
  `AccountEnumeration` (`T1087`), `LocalAccountEnumeration` (`T1087.001`),
  `DomainAccountEnumeration` (`T1087.002`),
  `EmailAccountEnumeration` (`T1087.003`), `CloudAccountEnumeration` (`T1087.004`),
  `PeripheralDeviceDiscovery` (`T1120`), `SystemTimeDiscovery` (`T1124`),
  `PasswordPolicyDiscovery` (`T1201`), `BrowserInformationDiscovery` (`T1217`),
  `DomainTrustDiscovery` (`T1482`), `VirtualMachineCheck` (`T1497.001`, `T1497`),
  `UserActivityCheck` (`T1497.002`), `TimeBasedCheck` (`T1497.003`), `SoftwareDiscovery` (`T1518`),
  `SecuritySoftwareDiscovery` (`T1518.001`), `BackupSoftwareDiscovery` (`T1518.002`),
  `CloudServiceDiscovery` and `HostedServiceDiscovery` (`T1526`), `CloudServiceDashboard`
  (`T1538`),
  `CloudInfrastructureDiscovery` (`T1580`), `ContainerResourceDiscovery` (`T1613`),
  `SystemLocationDiscovery` (`T1614`), `SystemLanguageDiscovery` (`T1614.001`),
  `CloudStorageObjectDiscovery` (`T1619`), `DebuggerCheck` (`T1622`), `DeviceDriverDiscovery`
  (`T1652`), `LogEnumeration` (`T1654`), `VirtualMachineDiscovery` (`T1673`) and
  `LocalStorageDiscovery` (`T1680`). Each is a finding with its lines, a row of the timeline,
  and in the impact `Environment mapped`, the action `Follow what was enumerated` and the
  mitigations.
- The activities read the commands of Windows, Linux, macOS, ESXi, a network device, the clouds
  and containers: `net`, `wmic`, `netsh`, `nltest`, `dsquery` and `query`; the files of `/etc`,
  `/proc`, `/sys` and `/var/log` by the command that reads them; `dscl`, `system_profiler` and
  `networksetup`; `esxcli` and `vim-cmd`; `show` in quotes, at the start of a line or after a
  prompt; `aws`, `az`, `gcloud` and `gsutil`; `docker` and `kubectl`.
- A function, a library or an operation the analytics name alone is an activity where a file
  names it: `EnumWindows`, `CreateToolhelp32Snapshot`, `IsDebuggerPresent`,
  `NtQueryInformationProcess`, `OutputDebugString`, `Sleep(`, `WaitForSingleObject`, `usleep(`,
  `nanosleep`, `NSTimer`, `pcap_open_live`, and `DescribeInstances`, `ListBuckets`,
  `GetAccountPasswordPolicy`, `ListInventory`, `GetLogEvents` and `ListObjectsV2` as an
  interface or a log of AWS writes them. The address of a console of a cloud is
  `CloudServiceDashboard`, and the address list of Outlook `EmailAccountEnumeration`.
- `ServiceDiscovery` reads `tasklist /svc`, `net start`, `launchctl list`, a command that lists
  or reads `/etc/init.d` and `ps` searched for `com.apple.`, and `NetworkShareDiscovery` reads
  `smbutil view` and `sharing -l`.
- What a discovery acts on is a target and stands in the columns of its finding: the account
  `net user` is asked about, the file a command reads, `/etc/passwd` or a history of a browser,
  the log `wevtutil` queries or the file of `/var/log`, the host `net time` asks, the bucket
  `aws s3 ls` lists and the namespace of `kubectl`.
- A command with a flag that the analytics file under several techniques shows each of them.
  `cat /etc/passwd` is `T1033`, `T1087` and `T1087.001`; `net user` `T1033` and `T1087.001`;
  `sc query` `T1007`, `T1518.001` and `T1518.002`; `ps aux` `T1518.001` and `T1518.002`;
  `reg query` `T1012` and `T1518.002`; `systemsetup -gettimezone` `T1124`, `T1614` and
  `T1614.001`; `getent group` `T1069` and `T1069.001`; `show arp` `T1016` and `T1018`;
  `vim-cmd vmsvc/getallvms` `T1673` and `T1680`; `aws ec2 describe-instances` `T1082`, `T1526`
  and `T1580`. `netsh wlan` is `T1016.002` whatever follows, and `net view` `T1135` with a host
  or without.
- Where the analytics name what a sensor records and no tool, the activity is what a script or
  a log holds of it:
  - `execve`: the commands an audit log of Linux records are read as those of a script are. The
    arguments of an `EXECVE` record, the command of a `USER_CMD` record and the title of a
    `PROCTITLE` record are decoded, hexadecimal and pieces included, and so are the `execve`
    calls of an `strace` output. `chage -l root` in an audit log is `PasswordPolicyDiscovery`.
  - A record of connections is read together. A host reached at ten ports or more is
    `NetworkServiceDiscovery`, in the lines of `tcpdump`, netfilter, Sysmon event 3, auditd,
    Zeek, the Windows firewall, netflow and `strace`; a host reached at one port, however
    often, is not. `activities.json` declares the forms under `spread`.
  - A scan is also what a script writes, a loop over ports with `connect_ex`, `TcpClient` over
    a range or `/dev/tcp/$host/$port`; what a scanner answers, `Nmap scan report for` and
    `22/tcp open`; and what a sensor names, `ET SCAN` and `(portscan)`.
  - The functions, classes and keys of Windows: `GetVersionEx`, `GetNativeSystemInfo` and the
    key of the processor for `T1082`; `NetUserEnum`, `LookupAccountSid`, `DirectorySearcher`
    and `[adsisearcher]` for `T1087`; `Win32_Keyboard`, `SetupDiGetClassDevs` and the key
    `USBSTOR` for `T1120`; `winget list` and `Win32Reg_AddRemovePrograms` for `T1518`.
  - What a guest of a hypervisor leaves, for `T1497` and `T1497.001`: the keys, drivers,
    services, processes and libraries of VirtualBox, VMware, Hyper-V, QEMU, Parallels and
    Sandboxie, the first bytes of the address of a network card, and the classes and functions
    that give the number of processors and the size of memory.
  - What a person at a system leaves, for `T1497.002`: `GetLastInputInfo`, `GetCursorPos`, the
    keys `RecentDocs` and `UserAssist`, and a count of the files of a desktop.
  - The sign-in to a console, for `T1538`: `ConsoleLogin` of CloudTrail, the application
    `Azure Portal` of Entra ID, `user.session.access_admin_app` of Okta, and the admin pages of
    Salesforce, Slack, Zoom, Exchange and SharePoint.
- Accounts and groups are found where a function, a macro or an address lists them:
  `AccountEnumeration` reads the directory classes of macOS, `GetObject("WinNT://")`,
  `ADSystemInfo`, `WScript.Network`, `Application.UserName` and `Environ("USERNAME")` of a
  macro of Office, `ListUsers` and `GetAccountAuthorizationDetails` of AWS, the users of Auth0,
  OneLogin, Duo, JumpCloud, Keycloak, Jira, GitHub and Zoom, `users.list` of Slack and
  `SELECT ... FROM User` of Salesforce. `CloudGroupEnumeration` reads the groups and roles of
  AWS, Azure, Google Cloud, Okta, Google Workspace, Slack, Zoom, GitHub, Jira and Salesforce.
- The services of a cloud are found at the address each is asked at: Azure Resource Manager,
  Microsoft Graph, the Okta API, Microsoft 365, the Admin SDK of Google Workspace and the Zoom
  API, and the commands of AADInternals, ROADtools and GAM. A request that writes shows none.
  `HostedServiceDiscovery` reads Salesforce and Slack by the question, however it is sent: the
  objects and the tooling interface of Salesforce, `sf org list`, `team.info`,
  `conversations.list` and `admin.apps.approved.list`. `AzureResourceEnumeration` shows `T1526`
  beside `T1580`.
- More of what the analytics name: AppleScript that lists windows or runs a capture, with
  `osascript` or in a file of its own; the mirror of a cloud, `New-AzVirtualNetworkTap`; the
  address list of Exchange, `AddressEntries`, `ResolveNames` and `oab.xml`; `ls /Users`;
  `fsutil fsinfo drives`; a wait by `ping -n`, `ping -c N -i N`, `timeout /t`, `WScript.Sleep`
  and `nanosleep`; backup software by `wbadmin get versions`, `vssadmin list shadows`,
  `tmutil listbackups`, `Get-VBRJob`, `/etc/rsnapshot.conf` and the word `backup` beside a
  command that lists; the instance metadata of Azure for `T1614`; `PTRACE_TRACEME`.

- More of the secrets an application keeps are found. By the name of a field: a passphrase, and
  the keys `AccountKey`, `SharedKey`, `ENCRYPTION_KEY`, `SIGNING_KEY`, `MASTER_KEY`, `APP_KEY`
  and `SECRET_KEY_BASE`. By where a value stands: a flag such as `--client-secret`, `--token`
  or `--api-key`; an argument of a call, `Client(api_key="...")`; a part of a connection
  string inside another value, `Pwd=...`; a setting of `web.config`; a password of
  `unattend.xml`; a value of the registry, read or written; the key of a wireless network in
  the output of `netsh`; a line of `.netrc`, `.pgpass` or `htpasswd`; the `auth` of a Docker or
  npm configuration; an address with a password and no user, `redis://:pw@host`; and `:=` of Go
  and `=>` of PHP between a name and its value.
- A key is found by its shape where no field names it: the secret of an application of Entra ID,
  the signature of a shared access address of Azure, a webhook of Slack, Discord or Teams, a
  token of a Telegram bot, and the keys of Groq, Replicate, xAI, Perplexity, LangSmith,
  Pinecone, Tavily, E2B, HashiCorp Vault, Databricks, Docker Hub, Atlassian, Shopify, New
  Relic, Sentry, Grafana, Postman, Notion, Figma, Linear, Square, Doppler and Supabase, with
  the service each is of. A private key block of PGP is a private key.

### Changed

- The README says in its first lines that the tool is for incident response and that the AI
  agent is an attacker's, such as ARTEX, and it lists the ARTEX records. It shows the banner of
  the project, `docs/slopmop.png`.
- The README's reference to where the standard documents are kept is amended.
- What stands where a secret would is no longer reported as one. `exposures.json` declares it
  under `placeholder`: code that fetches a secret, `get_token()` and `os.getenv(`; a reference
  to one, `args.secret` and `var.db_password`; the name of an option's value, `PASSWORD`; a
  word that says a value comes here, `your_api_key_here`; a type or a state, `string` and
  `expired`. A field that only ends as a secret does is excepted: `boarding_pass`, `nextToken`
  and `csrf_token`. `changeme` is still reported: systems ship with it.
- `tactic.Table.Classify` returns the places of a command, each a tactic and a technique, and
  `Tactics` its tactics. `Technique` is gone.
- A wait is a command. `sleep` of a shell, `Start-Sleep` and `sleep` of PowerShell and
  `time.sleep` of Python were read as nothing, and so was `w`, as every word of one letter is.
- These lines showed no activity and show one: `net user`, `net view`, `net use`, `docker ps`,
  `kubectl get pods`, `cat /etc/passwd`, `tail /var/log/syslog`, `nc -zv`, `wevtutil qe` and
  `az role assignment list`. A listing of the containers through the socket of Docker is
  `ContainerResourceDiscovery` as well as `ContainerEscape`, and `systemctl status auditd` is
  `SecuritySoftwareDiscovery` as well as `ServiceDiscovery`.
- `$USER` and `$LOGNAME` show who is signed in where a line prints one, keeps it or tests it.
  As an argument of another command, `-u "$USER"`, either shows nothing.
- An output that holds the answer of a scanner shows Discovery: a file of `nmap` results had
  no tactic, and the period of its script now runs to it.

## [0.6.4] - 2026-11-19

### Added

- The findings are saved as CSV as well, `findings.csv`, beside `findings.json`: the same rows
  under the same columns, a row to a line. A run saves eleven files, and its last line names
  `findings.csv` among them.
- A finding has `what`: the lines that show an activity as the report writes them under `what`,
  each with its place, and every one of them where the report lists the first three.
  `findings.json` holds them as one string, a line to each, and `findings.csv` as one cell with
  `; ` between them.
- A finding has `targets`, what its lines act on, each with its kind, as an impact has in
  `report.json`.
- A finding has a column for each kind of thing it names: `ip`, `host`, `port`, `url`, `share`,
  `account`, `tenant`, `application`, `role`, `resource`, `vault`, `secret`, `key`, `task`,
  `service`, `process`, `command`, `file`, `archive`, `log` and `registry`. They list what its
  lines act on, what the exposure holds on those lines, and what the indicators of each command
  are of. Every kind of target of the Targeted section has a column. A command is read on every
  line it is continued on, with each variable the file sets given its value, so an address that
  a script holds in a variable is in `ip`. An indicator names itself in the column of its type,
  and a tactic names nothing.
- A command that uses a share is an activity. `NetworkShareDiscovery`, `T1135`, is a command
  that lists the shares of a host: `net view \\host`, `net share`, `Get-SmbShare`,
  `smbclient -L`, `smbmap`, `--shares` of `nxc`, `showmount -e` and others.
  `NetworkShareConnection`, `T1021.002`, opens a share: `net use`, `New-PSDrive`,
  `New-SmbMapping`, `pushd`, `mount` and `smbclient`. `NetworkShareCollection`, `T1039`, copies
  from a share, and `LateralToolTransfer`, `T1570`, copies to one: `copy`, `xcopy`, `robocopy`,
  `move`, `Copy-Item`, and `get` and `put` of `smbclient`. `NetworkShareConnectionRemoval`,
  `T1070.005`, closes one: `net use /delete` and `Remove-SmbMapping`. Each is a finding with
  its lines, a row of the timeline of its intent, and in the impacts, the actions and the
  mitigations. A share that is made, `net share name=path`, is no activity.
- The share a command acts on is a target: the Targeted section lists the shares, each with
  the activities that acted on it, as the command writes it.
- A finding names the shares on its lines, in `share`. A share is found by how a command writes
  it: a path of Windows, also in a string that doubles each backslash, the path a tool of SMB
  or `mount` is given, an address of `smb://`, and the host and the share `smbmap` and `nxc`
  are given apart. It is written one way, `\\host\share`, whichever way its slashes lean.
- `commands.json` lists those columns as the `entities` of the `finding` class, each with the
  labels of the targets, the kinds of exposure and the indicator types it holds, and the
  patterns that find a value by how a command writes it. The tables are refused when an entity
  is no column, reads nothing, reads what its table lacks or another entity reads, or has a
  pattern whose value names a group the pattern lacks.
- `render.Lines` is a value of lines of text: one string in JSON and one cell in CSV. A line of
  evidence of `internal/activity` has `Last`, the line a command continued over lines ends on.

## [0.6.3] - 2026-11-18

### Added

- The release workflow builds the binary from any branch when it is run without `publish`, and
  keeps it with the run for 14 days: a change is tried as a built binary before it is merged.
  Such a build is `v0.0.0`, which is no release.
- A release carries an attestation of its provenance:
  `gh attestation verify slopmop-<version>-windows-amd64.exe -R Get-Sybers/slopMop` shows that
  the release workflow of this repository built the file.

### Changed

- `report.html` is set in Verdana, every text of it. The headings and the notes were in the
  interface face of the machine, and the values, the identifiers and the names of files in a
  monospace face. A machine that has no Verdana sets the page in its own sans-serif face.
- The release workflow takes no version. It publishes the newest version `CHANGELOG.md` names,
  the one raised in the pull request that cuts the release, when it is run with `publish` on
  `main`. The version was typed in when the workflow was run.
- A release is made once: a publish stops when the tag of the version is there already, when
  the run begins and again before the release is made.
- The binary is built by a job with a token that reads. A second job, the one with a token that
  writes, runs no code of the repository: it takes the build, checks it against its checksum
  and publishes it from the `release` environment, where a required reviewer approves a release
  when the repository settings name one. One job with a token that writes did both.

### Fixed

- The stamp of a released binary says what it is. `go version -m` shows the version, the commit
  and `vcs.modified=false`, and a clone of the tag, built with the same Go and the same command,
  gives the same file. The release workflow builds from the checkout as it was checked out,
  tagged with the version, writes the release notes after the build, and stops when the stamp
  of the built file says otherwise. It wrote the notes into the checkout before it built, and
  the tag was made after: every binary from 0.1.0 to 0.6.2 is stamped
  `v0.0.0-<time>-<commit>+dirty` and `vcs.modified=true`, with nothing changed in its source.

## [0.6.2] - 2026-11-18

### Changed

- A block of the timeline is a table of what was identified and what follows from it. A row is
  an ATT&CK technique, then the tactic it is of and the ATLAS technique it infers, each by its
  identifier and its name. A block listed the identifiers and the names of its techniques
  alone, those of ATLAS after those of ATT&CK, and no tactic.
- Every block has its rows in the same columns. In `report.html` the columns are headed once,
  above the first block, and the names of the blocks line up; each block sized its own
  columns, so the names of the techniques began at a different place from block to block. A
  narrow screen sets a technique above its tactic and its ATLAS technique. In `report.md` a row
  is an item of the block.
- An ATLAS technique follows from an ATT&CK technique, and an activity names none.
  `internal/mitre/analogues.json` gives an ATT&CK technique the ATLAS technique that stands for
  it where no technique of ATLAS refers to it; `activities.json` gave it to some of the
  activities that show the technique. A reverse shell has the ATLAS technique of the socket it
  opens, `AML.T0072`. The ATLAS techniques of a row of `findings.json`, `intents.csv` and
  `report.json` stand in the order of their identifiers.
- The tactics of an activity follow from its techniques, and the tables are refused when they
  do not: when ATT&CK files a technique of an activity under none of its tactics, or files none
  of its techniques under one of its tactics.
- A command is a technique. `tactics.json` files a command under the ATT&CK technique it is by
  its name, and the tactic of the command is the tactic that holds the technique; a command
  gave a tactic and no technique. 210 of the 481 commands are filed, under 64 techniques, and
  the tables are refused when ATT&CK does not file a technique under the tactic. A command
  shows its technique as an activity does: in the block and the row of its intent, in the
  impact of its tactic and in the mitigations, which have more rows for it.
- A command whose technique is not named gives its tactic alone, and the timeline lists it as a
  tool of that tactic. The 166 commands of Discovery are among them.
- An account the scripts collected shows a technique of discovery, by its shape, at the output
  that holds it first: `T1087.002` for a name after its domain or a name of a directory,
  `T1087.004` for an account of a service, `T1087.003` for an address, `T1087.001` for a line
  of the password file, `T1033` for the line that says who a command runs as or who is signed
  in, and `T1087` for an account of no shape. `exposures.json` lists the shapes under
  `accounts`. What an output shows so is an activity with the lines that name the accounts, so
  it stands in the findings, in the block and the row of its intent, under its tactic and in
  the mitigations.
- A security identifier shows a technique in the same way, by its authority and its relative
  identifier: `T1069.001` for a group of the machine, `T1069.002` for a group of a domain,
  `T1069` for the group of every user, `T1087.002` for the account of the ticket service and
  `T1087` for another account. An identifier a domain or a machine gave out is a group where
  its line calls it one. A listing by relative identifier shows what it lists. The shapes are
  under `identifiers` in `exposures.json`.

### Fixed

- The name of a group is no username. A listing of groups gave `Administrators` of
  `BUILTIN\Administrators` as a username, and a word of a name such as `Enterprise Admins`;
  a name on a line whose security identifier is of a group is left out.
- A tactic that the tools of a script give stands in the block of its intent: in the row of
  the technique a tool is filed under, or in a row with the tools whose technique is not
  named. A script whose name begins with its intent, such as `i201_scan.sh`, stood under a
  tactic in the Tactics section while the block of the intent named none: a block listed only
  the techniques of activities.
- The Tactics section and the timeline agree, each from its side. A tactic lists every file
  that shows it, an output as well as a script, and names under `intents` the intents of those
  files; the block of each of those intents has the tactic in a row. A tactic that only an
  output showed stood in the block of its intent and in the count of the summary, and not in
  the Tactics section or among the tactics of `findings.json`.
- The test that the Tactics section and the timeline agree sets the time of each of its files.
  It wrote them in no order and expected the intents of a tactic by their numbers, which holds
  only while the files have one time: the intents stand in the order they began, and the test
  failed on macOS, where each file has a time of its own.

## [0.6.1] - 2026-11-18

### Added

- A **Tactics** section, after the summary and before the timeline: each tactic the scripts
  show, most severe first, with its ATT&CK and ATLAS identifiers and the scripts that show it.
- A secret is linked to whose it is and what it is used against. One that no rule gives an
  account is of the one account its line names, or of its one application: the password of
  `sshpass -p`, of `--password`, of `/p:` and of a secure string beside a credential. A JSON web
  token is of the account its claims name. A secret with no known service is for the audience
  of a token, or for the one host its line names: `password of admin, dc01.corp.local`. The
  name and password of basic authentication are read out of its base64, and those of
  `curl -u`, of `-U name%password`, of `net user ... /add`, of `chpasswd`, of `ldapsearch -D ...
  -w` and of `domain/name:password@host` are read as well.
- An encoded secret is written decoded in the report: a JSON web token as its claims, base64
  that holds text as the text, a JSON document in base64 as its members, a key block as its type
  and fingerprint. `exposure.csv` holds the value as it stands and a `decoded` column beside it.
  A value that is not text when decoded is written as it stands.
- An impact, an action and a mitigation list the exposed accounts and credentials they concern,
  under `exposed`: every one of the kinds the entry is about, the credentials in the files that
  show the entry and the accounts on the lines that show it. `report.json` has an `exposed`
  column that holds every one.
- The tasks among the targets are listed with the task name and what the task runs. A task name
  in single quotes and one registered through the task service are read.
- The resources among the targets are listed with the activity first and the resource after
  it, under the columns `acted on by` and `resource`.
- The passwords and secrets of the exposure are listed under the columns `what`, `seen`,
  `value`, `found in`: what a secret is and whose, before the secret itself.
- A watchlist match is named in the block of its intent or its period.

### Changed

- The timeline is one section of blocks: a block for each ARTEX intent where the files name
  intents, and a block for each period of the same tactics where none does. The table of
  periods and the separate `intents` section are gone; `intents.csv` is unchanged. A block
  whose files show no technique says `no MITRE ATT&CK technique identified`.
- The findings are the activities. The tactics have their own section, and the indicators are
  in `findings.json` and counted in the summary; the report lists none.
- An impact, an action and a mitigation no longer quote commands or name scripts and what a
  command acts on: the findings quote each command once. `report.json` keeps the `targets` and
  the `evidence` of each.
- One secret of one account is one row of the exposure, which names every host the secret is
  used against, under either way of writing the account, `svc` and `svc@corp.example`. A secret
  named under two forms is one row.
- An account that is both a username and an email address is listed as the address. A login to
  a host, `scp file deploy@bastion01.corp.internal:`, is a username and a device and no longer
  an email address.
- A username given to a command as an identifier, as a service principal is, is an application.
- Archive creation covers 7-Zip under each of its names and with a path, `rar`, `gzip`, `bzip2`,
  `zstd`, a dump piped through a compressor, `makecab`, `Compress-7Zip`, the .NET `ZipFile`
  class and the archive calls of Python, and names archives of any of their extensions. An
  archiver named in a sentence, or at the end of a file name, is no archive.

### Removed

- The **Notable files** section and its rows of `report.json`: the tactics and the findings
  name the files.
- The indicators group of the findings in the report.
- Usernames among the targets: `targeted.json` and the Targeted section hold the email
  addresses, the hostnames and the IP addresses the scripts name. The exposure holds the
  usernames.

### Fixed

- A username is no longer read from a sentence that follows a field name, as `verify` was from
  `# Check user: verify the account exists` and `Mon` from `Last login: Mon Oct 20`. Neither
  is a date, a version, an identifier, a hash, a file name, a placeholder, the system account,
  a storage account, the word after `-u` of a command that takes no account, a line break
  written `\n`, or a folder in a path. The accounts of `id`, `whoami`, `who`, `sudo -l`, a rule
  of `sudo`, `useradd`, `net user`, `net localgroup`, the account cmdlets, `/u:` and an ARN of
  AWS are read.
- A line of `=` signs, of dashes or of any signs alone is no secret and no key, so a heading
  such as `===== Access Token =====` leaves nothing in the exposure. A sentence after a field
  name, `password: must be at least 8 characters`, is no password, and `NOPASSWD` of a rule of
  `sudo` names none.
- The hostnames among the targets leave out the hosts of vendors that any script reaches for:
  `www.google.com`, `graph.microsoft.com`, `login.microsoftonline.com`, package registries,
  the mirrors of distributions and certificate authorities. A host a tenant names under a
  vendor's domain, such as `contoso.sharepoint.com`, stays.
- An archive written as the last word of an upload, `curl -T docs.zip https://host/docs.zip`,
  was read as a `zip` command.

## [0.6.0] - 2026-11-18

### Added

- `-start <time>` and `-stop <time>` set a window of time on what a run reads. `-start` alone
  looks forward from its time and `-stop` alone looks back from it. A file whose time is
  outside the window is not opened, so it is not hashed, not analysed and in no saved file.
  The time of a file is the one the timeline places it at: the time in its name, or else when
  it was last modified. A time is a day or a day and a time, UTC unless it names a zone; a day
  alone is the whole day, and a file named by a day alone is in the window when any part of
  that day is.
- The summary of a run with a window has the row `left out`, with the number of files outside it
  and what the window left out, on the screen, in the saved reports and in `report.json`.

- `files.csv` has the column `path`: the whole path of each file on the machine of the run.
- A finding in `findings.json` has `first` and `last`, the times of the earliest and the latest
  file that shows it.
- `indicators.json` says what a match of a type must not follow, `not_preceded_by`, as it says
  what must not follow it. `sift.Backwards` turns that expression round, so it is run from the
  match backwards: from one place, not from each of the bytes before the match.
- A file belongs to the ARTEX intent its own name holds: `i` and a number with no letter and no
  digit before or after them, as in `i1042_scan.sh` and `cmd-i1042.stdout.txt`. The name of a
  file decides before the folder it lies in, and the intent owns the techniques of each of its
  files.
- A file is read with its creation time, where its file system records one. `files.csv` has the
  column `created`.
- The table of the intents has `timed_by`: whether the period of an intent is read from
  creation times, from the times of the timeline, or from both.
- The exposure names tenants, SSH keys, API keys, applications and cloud resources, beside the
  passwords, usernames, email addresses, devices and addresses. A tenant is a directory
  identifier or a domain of `onmicrosoft.com`. An SSH key is a public key by its fingerprint,
  the header of a private key, or the key file `ssh -i` is given, each with the user and the
  host the evidence gives it. An API key is a value in the form a service gives its keys, or
  under a field that names a key.
- A value of the exposure has a `service`: what it gives access to, such as `Microsoft 365`,
  `Google Cloud`, `AWS`, `GitHub` or `OpenAI`, and the host of an SSH key. It is read from the
  form of the value, from the issuer of a JSON web token and from the name of the field.
  `exposure.csv` has the column `service`, and `exposures.json` lists the services.
- The Exposure section lists what is of Microsoft 365 and what is of Google Cloud in a group of
  each, whatever its kind.

### Changed

- The time of a file has one definition, `evidence.File.Time`, which the timeline and the
  reading share. `inventory.Scope` says how much of a folder is read: the depth, the
  window and what is told of each file.
- The files and the exposure are saved as CSV, `files.csv` and `exposure.csv`, in place of
  `files.json` and `exposure.json`: a line of keys and a line per row. A value that does not
  apply is an empty cell, and a text that a spreadsheet would read as a formula follows an
  apostrophe.
- The `evidence` of a finding in `findings.json` is an array with one object per line: the
  `time` of its file, the `file`, the `line` and the `text`. It was one string.
- `commands.json` names the format of each saved table, `json` or `csv`.
- An API key under a field whose name ends as `apikey`, `secretkey` or `accesskey` does, and
  an AWS key, is of the kind `apikey` and no longer of `password`. The header of a private key
  of SSH is of the kind `sshkey`.
- A value of the exposure is folded into the same value of which the evidence says more, its
  account or its service, where a secret was folded only into one with an account.
- The Intents section is the Intent timeline: a line of blocks, one for each intent, in the
  order the intents began. A block names the intent and the period it ran for, and lists each
  of its ATT&CK and ATLAS techniques by its identifier and its name, a sub-technique after the
  technique it is part of. Every intent has its block, however many there are.
- The intents are saved as CSV, `intents.csv`, in place of `intents.json`. A row begins as the
  table of the intents does, with `from`, `until`, `intent`, `attack`, `atlas` and `files`, and
  holds every file of the intent; `task`, `seconds`, `timed_by`, `severity`, `tactics` and
  `activities` follow.
- An intent runs from the first of its files to be created until the last. It ran from the
  earliest to the latest time of the timeline: the timestamp in a file name, or else the
  modified time. A file whose creation time is after its last change is a copy, made when it was
  copied, and keeps the time of the timeline, as does a file with no creation time; the last
  line of the section counts those files.

### Removed

- `-secrets`. A secret is written as it stands in the evidence, on the screen and in every
  saved file: in the exposure, in a command quoted as evidence, in a target and among the
  indicators. It was masked unless `-secrets shown` was given.

### Fixed

- The release workflow checks `intents.csv`, the file a run saves, before it publishes. It
  looked for `intents.json`, which is saved no longer, so no release could be cut.
- A version number is not reported as an IPv4 address. Four numbers are an address only when
  none has a leading zero and the first is not 0, `0.0.0.0` apart, and they are left out where
  the text says they are a version: after `version`, `ver`, `build`, a comparison, `^`, `~`, a
  package name and a hyphen or the name of a browser, beside a fifth number, and before a
  suffix such as `-rc1` or `-1ubuntu2`. `0.1.5.3` and `Chrome/120.0.0.0` are no longer
  indicators.

## [0.5.5] - 2026-11-17

### Changed

- The Timeline section tells what was done, not what files there are. An entry is a period: the
  files, one after another, that show no tactic the first of them does not, with its first and
  last time, the number of its files, its tactics, activities, tools, watchlist matches and
  intents. A file that shows no tactic and no watchlist match is counted in the last line and
  not listed, whatever its role. Of more than 40 periods the first 20 and the last 20 are shown.
  A folder of 2,198 files whose timeline was 6,836 lines is told in 14 periods. `trace.json`
  holds every file, as it did.

### Added

- A run says what it is doing. On a terminal one line on standard error names the stage, of
  five, how many of the files or of the saved files are done, how long the stage has lasted and
  the file the run has been at for longest, and is taken off before the report is printed.
- `-progress shown|hidden`. `hidden` says nothing on a terminal; `shown` writes a line when a
  stage begins and every ten seconds while it lasts where standard error is not a terminal,
  such as a log file. Without it nothing is written there, and standard output is unchanged.
- `internal/progress`, which writes the line.

### Fixed

- A run writes nothing outside its output folder. When the folder already held a symbolic or a
  hard link named as a saved file is while it is written, such as `findings.json.part`, the
  file was written through the link, into whatever it led to: a file elsewhere, or one of the
  evidence. The output folder is opened as a root and each file is made new in it, so the link
  is replaced and what it led to is left alone. Before 0.5.4 the same held of a link named as
  the saved file itself, such as `findings.json`.
- A save that fails while the files are given their names removes the parts that are left.

## [0.5.4] - 2026-11-17

### Changed

- The saved tables are written one row at a time instead of being built whole in memory, and
  each saved file is written as `<name>.part` and renamed when every file is complete. The bytes
  of every saved file are unchanged, and a run on a large folder holds less than half the memory
  it did.
- An expression is run only where a match can be. `internal/sift` reads each expression once, when
  its table is loaded, for the texts every match holds and the bytes a match is made of, and a
  text, a line or a run of bytes that cannot hold a match is left alone. The indicators, the
  activities, the exposure patterns and pairs, the variables and the encoded payloads are all
  searched this way. What a run finds is unchanged, and a run on a large folder takes less than
  half the time it did.
- The literals of all the activity patterns are looked for in one pass over a text, and each
  pattern then reads the lines of its own. A pattern whose literal holds a line break is refused
  when `activities.json` is loaded: it matches no line.

### Fixed

- An activity whose line writes `s` as the long s or `k` as the Kelvin sign is found. The
  expressions always matched such a line, and the search for their literals passed it over.

## [0.5.3] - 2026-11-17

### Changed

- The timeline and the `trace.json` `time` field write every instant as one ISO-8601 UTC stamp,
  whether it comes from the file name or the modified time. A file-name timestamp is read as UTC,
  so a time column no longer mixes a bare token or a Unix epoch with an ISO instant. The intent
  `first` and `last` fields follow; the file name's own token stays in the `file` class `name_time`.

### Added

- The Targeted section lists every entity an activity acted on, grouped by label: accounts,
  hosts, files, services, URLs and others. Each entry names the value, the activities that
  touched it and the evidence lines, so a responder sees at a glance which entities were
  affected and what happened to each.
- `docs/artex/records.md`, recording the files ARTEX writes about its own work: where the intent
  number comes from, the data folder, the formats of its transcripts, spilled output and context
  archives, its session names, the vocabulary of its graph and the tools that write results back,
  from reading twelve checkouts of ARTEX and its forks.

### Fixed

- The overflow line under an impact, a remediation, a mitigation, a finding activity or a targeted
  value names the saved file that holds the lines it omits, such as `report.json` or the saved
  findings, not "the saved report", which keeps the same limit and never held them.
- An activity and a tool citation for the same command on the same line no longer both appear in
  impact and remediation evidence. The duplicate is suppressed by keying on the file, line and
  bare command text.
- A section whose groups are all empty no longer appears in the report. A fixture without ARTEX
  intents no longer prints "Intents: none".
- The "Commands generated by an AI agent" impact is now low severity, not medium. It no longer
  floors the verdict of every run to at least medium.
- An unresolved shell variable in a subject pattern (such as `$JOB` or `$PORT`) is kept as a
  target instead of being silently dropped. Remediation evidence now shows what a command acted on
  even when the script never sets the variable.
- `docs/artex/findings.md` states that `task-%d-exp-%d-worker-i%d` is the key of the side
  questions an operator asks about a worker, and that `noa` is the folder where the SDK archives
  the context of a conversation.

## [0.5.2] - 2026-11-17

### Added

- `-cores <percent>` sets how much of the processors of the machine a run may use, and
  `-memory <percent>` how much of its memory the run tries to stay within. Each is a percentage
  from 1 to 100 of the machine the run is on. Neither changes anything the run writes.
- A run tries to stay within 75 percent of the memory of the machine when `-memory` is not given.
- `internal/device`, which reads the processors and the memory of the machine on Linux, Windows
  and macOS.
- `docs/artex/report.md` and `docs/artex/findings.md`, recording which markers survive a fork of
  ARTEX and which are specific to one build, from reading twelve checkouts of ARTEX and its forks.

### Changed

- A run uses every processor. The files are analysed apart from one another; a large text is
  searched for each indicator pattern and each activity apart, and in pieces cut at line breaks
  where a pattern's matches stay in a line; the saved files are made apart from one another. The
  output is byte for byte what one processor gives.
- An indicator pattern whose every match holds a fixed text, such as `://` or `@`, is tried only
  on the lines that hold it.
- The input directory is read on every processor, not one file after another.
- The report is assembled in time that grows with the evidence, not with its square. The files
  behind an impact, an action, a finding and an output are gathered through a set, and the affected
  values of an impact are deduplicated through one. A folder of 24,000 files that did not finish in
  two minutes is reported in about forty seconds, and one of 6,000 files in half the time it took.
- A 50 MB log that took 59 seconds takes 15 on four processors and 49 on one. The peak of memory
  for that log rises from about 610 MB to about 810 MB.

## [0.5.1] - 2026-11-17

### Fixed

- An output folder on another drive than the input folder is no longer refused as being inside
  it. Two paths on two Windows volumes could not be compared, and that was read as "inside", so
  `-outdir` on another drive failed and the default output folder was never the current directory.
- An input folder on a volume that cannot resolve its links, such as some mounted disk images, is
  compared by its path and by the folder it is, and is no longer refused.
- A drive that is read whole, such as `-inputdir E:\`, gives the output folder the letter of the
  drive, `slopmop-E`; it had no name to give.

## [0.5.0] - 2026-11-17

### Added

- The `intents` section of `report`: a timeline of the ARTEX intents. An intent is read from its
  run folder, `tasks/<task>/i<number>`, or from the session name `exp<number>-worker-i<number>`.
  Each row gives the first and last time of its files and the span between them, its tactics, its
  ATT&CK techniques and its ATLAS techniques, and each activity with the techniques it brings.
- `intents.json` holds the `intent` class, one row per intent. A run saves ten files.
- The `trace` class has an `intent` key, and a step of the timeline names its intent.
- The summary counts the intents when a file belongs to one.
- `internal/intent` and its data file `paths.json`, which declares the rules that find an intent
  in a path.

## [0.4.1] - 2026-11-17

### Added

- `report` saves the report as Markdown and as HTML beside the plain text: `report.md` and
  `report.html`, each with every section. A run saves nine files.
- `report.md` writes a group of entries as a table or as a list, and every value and line of
  evidence as a code span, so a viewer shows it as written and makes no link of it.
- `report.html` is one page that needs no other file. It follows the light or dark setting of the
  browser, holds no script and no link out, and its content security policy loads nothing.
- The tables of the Markdown and HTML reports name their columns.

### Changed

- `commands.json` declares the saved report as a list of formats, each with its file name.
- The README states the one command, the nine sections and the seven saved files in tables, and
  leaves the packages to the architecture document.
- The architecture document follows the order of the pipeline, gives the watchlist a section of
  its own, separates the targets from the exposure and shows the import graph as it is.
- The output schema groups the rules of the report under layout, sections, places and limits.

### Fixed

- A folder of a Windows path that reads as a domain, such as `Microsoft.NET` in
  `C:\Windows\Microsoft.NET\Framework64`, is no targeted hostname.
- The release workflow runs the binary it publishes with the grammar of 0.4.0: `--help`, then
  `report`, and checks the saved `trace.json` and `report.txt`.

## [0.4.0] - 2026-11-17

### Added

- The readout of `report`: plain lines for reading, with a verdict line, `[x]`, `[!]` and `[i]`
  marks for high, medium and low, entries aligned in columns and detail lines under them. Colour
  is used only on a terminal, never with `NO_COLOR`, and on Windows only inside Windows Terminal.
- `report` saves every run to an output folder: `report.txt` with every section, and
  `files.json`, `trace.json`, `findings.json`, `targeted.json`, `exposure.json` and `report.json`,
  one per class. The folder is
  `slopmop-<name>` in the current directory, beside the input folder when the current directory
  is inside it, or the one `-outdir <folder>` names. An output folder inside the input folder is
  refused.
- The exposure: a section of the report and `exposure.json` list the usernames, email addresses,
  passwords and other secrets, devices and IP addresses the files hold. Each value says whether
  the scripts collected it or the attacker brought it, where it stands by file and line, and, for
  a secret, what it is and whose. `exposures.json` declares every rule.
- The targeted section: the usernames, IP addresses, hostnames and email addresses that the
  scripts name outright, saved as `targeted.json`. Each says whether the attacker knew it
  beforehand (`prior`) or an earlier output of the run held it (`discovered`, with that output),
  whether an address is private or public, and quotes the script lines that name it.
- A secret is masked wherever it would stand: in the exposure, in a command quoted as evidence,
  in a target and among the indicators. `-secrets shown` writes each as it stands.
- An impact and an action name their targets and quote their evidence: the account, file, unit,
  host or address each activity acted on, the lines that show it with their file and line, the
  first command of each tool behind a tactic, and the exposed values they concern. A mitigation
  carries the framework's own sentence and names each activity it answers with what that activity
  acted on. `report.json` gains the columns `targets` and `evidence`.
- An activity keeps the lines that show it and the subjects of each line; `activities.json`
  declares the subjects. A finding quotes its lines, and `findings.json` gains `evidence`. A
  variable the script sets is shown with its value.
- An exposed secret brings in `Credentials exposed` and `Rotate what was read` by itself, and a
  collected username, email address, device or address brings in `Environment mapped`.
- Packages `internal/exposure` and `internal/vars`.
- `internal/command/commands.json` declares the usage line, the options, the verbs with their
  sections and saved files, and the columns of each class.
- Linux activities, each with its ATT&CK techniques, an impact and a remediation:
  `ScheduledJobCreation`, `SystemdUnitCreation`, `AccountCreation`, `SshKeyPersistence`,
  `ShellProfilePersistence`, `KernelModuleLoad`, `DynamicLinkerHijack`, `SudoersModification`,
  `SetuidBit`, `ContainerEscape`, `SetuidFileSearch`, `ServiceDiscovery`, `ShadowFileRead`,
  `PrivateKeyRead`, `CredentialFileRead`, `ShellHistoryRead`, `CloudMetadataAccess`,
  `ProcessMemoryDump`, `ClusterSecretRead`, `LogDeletion`, `HistoryClearing`, `HistoryDisabling`,
  `SecurityToolDisabling`, `FirewallDisabling`, `Timestomp`, `ReverseShell`, `ArchiveCreation`
  and `ShellDownloadAndExecute`. `AccountCreation`, `FirewallDisabling`, `ServiceDiscovery` and
  `ArchiveCreation` also recognise the Windows commands.
- The shell parser follows a command that launches another, four levels deep: the string after
  `-c` of a shell or `su`, `eval`, the remote command of `ssh`, `find -exec`, `kubectl exec`,
  `docker exec`, `podman exec` and `python -c`.
- The shell parser reads the commands inside `$( ... )`, backticks, a subshell and a group.
- Encoded payloads: a Base64 literal that `echo`, `printf` or a here-string feeds to `base64 -d`,
  and one handed to the Python `b64decode`. A payload piped on into a shell is parsed as shell
  commands.
- Command fields of Falco and auditd records in a structured output: `proc.cmdline`,
  `proc.pcmdline` and `proctitle`.
- Wrappers `doas`, `setsid`, `watch` and `ionice`: the command behind one is the tool.
- Remediations `Undo privilege changes on hosts` and `Restore security tooling`.
- Fixture `linux`: a run on a Linux host in shell and Python, with an audit log and outputs that
  hold accounts, a hash, a password, a token and hosts.

### Changed

- The grammar is `slopmop -inputdir <folder> VERB [section ...] [options]`, and `report` is the
  one verb: `slopmop -inputdir <folder> report impact remediation`. It reads the folder and its
  sub-folders once. A bare word after the verb names a section, and no word means every section.
- An option is written with one dash or two and always takes a value: `-inputdir`, `-intelfile`,
  `-outdir` and `-secrets`.
- Help follows the command line. Asked for at any point, it prints what the line holds so far,
  what is still needed, what can be added, a `next:` line for the help of the next point and,
  once nothing is missing, the `run:` line. `slopmop -inputdir --help` explains the option,
  `slopmop -inputdir <folder> --help` lists the verbs, `slopmop -inputdir <folder> report --help`
  lists the sections, and with a section named it lists those chosen and those left.
- A notable file is one with a finding of high severity.
- The readout lists the first 40 indicators and says how many more the saved findings hold.
- `systemctl`, `chmod`, `crontab`, `history` and `tar` have no tactic by name. The activity on the
  line gives one, so `systemctl status`, `crontab -l` and `tar x` no longer claim Persistence,
  Stealth or Collection.
- `curl` or `wget` piped to a shell is `ShellDownloadAndExecute`, with ATT&CK T1059.004, and no
  longer `DownloadAndExecute`, which names the PowerShell technique.
- The impacts `Privileged access obtained`, `Persistence established` and `Data collected` and the
  remediation `Remove persistence` are worded to cover a host as well as a tenant.
- The activity table of `docs/03-Architecture.md` states the ATT&CK techniques of each activity
  and the tactics of ATT&CK 20.

### Removed

- The grammar `slopmop NOUN VERB`, the nouns `file`, `trace`, `finding`, `report` and `campaign`,
  the verb `list`, and their aliases. The saved JSON files carry what `file list`, `trace list`,
  `finding list` and `report list` printed.
- Selectors, the output flags `-o`, `-q`, `--no-headers` and `--tz`, the switch `--recursive` and
  the param `--severity`.
- `nouns.json`.

### Fixed

- The first command of a subshell was recorded with its bracket, as `(crontab`, and the last
  command of a group with its semicolon.
- A command whose argument is a substitution, such as `bash -c "$(curl ...)"`, took the tail of
  the address inside it for a tool.

## [0.3.0] - 2026-11-16

### Added

- `report list` lists the notable files after the counts: each script, output or other file that
  holds a finding at or above `--severity` (`high` unless given), with what was found in it and the
  files it is linked to.
- `report list` gives an impact report: what the findings mean, such as credentials exposed,
  persistence established or defences impaired, with the files that show it and the hosts or
  addresses affected.
- `report list` gives a remediation report: the actions that undo what was found, each with a
  priority.
- `report list` gives a mitigation report mapped to MITRE: for the techniques found, the
  mitigations MITRE ATT&CK and MITRE ATLAS link to them, each with the framework's own summary,
  the techniques it addresses and the activities and files that showed them.
- MITRE ATT&CK and MITRE ATLAS identifiers: every tactic names its tactic in both frameworks and
  every activity its techniques. `finding list` and `report list` show them in the ATTACK and
  ATLAS columns of the wide view.
- Package `internal/mitre` and `catalogue.json`: the identifiers, names and mitigation links of
  ATT&CK 20.1 and ATLAS 2026.10, written by `scripts/mitre.py` from the upstream files. The
  licences of both are beside it.
- Tactic `Impact`, and the impact `Commands generated by an AI agent`, which stands for the ATLAS
  technique for generated commands.
- Selectors `-summary`, `-files`, `-impact`, `-remediation` and `-mitigation` for `report list`.
- Package `internal/assess` and its data files `impacts.json` and `actions.json`, embedded and
  validated at load. A test fails when an activity has no impact or no remediation, or claims a
  tactic that ATT&CK does not give its techniques.
- Activities recognise an upload by `curl`, `wget`, `Invoke-WebRequest`, `Invoke-RestMethod` and
  the Python `requests` calls, a download by `wget` and `urlretrieve`, and `curl` piped to a shell.
- `cli.Usagef`, the usage error of a verb that rejects the value of a param.

### Changed

- The tactic `DefenseEvasion` is now two, as in ATT&CK 20: `Stealth` (removing or hiding traces,
  compiling after delivery) and `DefenseImpairment` (clearing logs, switching off tooling).
  `bcdedit`, `vssadmin` and `wbadmin` are `Impact`.
- `SharePointEnumeration` is Collection alone, and `ReflectiveCodeLoading` and
  `RuntimeCompilation` are Stealth alone, as ATT&CK files their techniques.
- The columns of `report list` are ITEM, SECTION, VALUE and DETAIL, with BASIS and FILES in the
  wide view; they were METRIC and VALUE. The counts keep their names and are the `summary` section.
- `curl`, `wget`, `Invoke-WebRequest`, `Invoke-RestMethod`, the Python `requests` and `urllib`
  calls, `openssl` and `base64` have no tactic of their own: they were Exfiltration whatever they
  did. The activity on the line gives the tactic.
- The Python `socket` calls are CommandAndControl; they were Exfiltration.

## [0.2.1] - 2026-11-16

### Added

- Batch files: `.bat` takes the `script` role, and `parse.ExtractBatch` reads a `.bat` or `.cmd`
  file for commands, variables, redirections and `certutil` transforms.
- Encoded payloads are read, never run: the argument of a PowerShell `-EncodedCommand` and a
  Base64 literal handed to `FromBase64String`, two layers deep. Their commands join the file's
  tools, and their text is searched for activities and indicators.
- Activities for living-off-the-land binaries and .NET: `FileDownload`, `FileUpload`,
  `DownloadAndExecute`, `ReflectiveCodeLoading`, `NativeApiCall`, `RuntimeCompilation`,
  `ProcessStart`, `NetworkSocket`, `SignedBinaryProxyExecution`, `RunKeyPersistence`,
  `ScheduledTaskCreation`, `ServiceCreation`, `EventLogClearing`, `LsassDump`,
  `RegistryHiveDump`, `RegistryQuery`, `CertificateExport`, `AmsiBypass` and `DirectorySearch`.
  They are found in any file, so C# source and an MSBuild project show them too.
- Tactic `CommandAndControl`, and binaries the table lacked: `msiexec`, `regasm`, `regsvcs`,
  `cmstp`, `odbcconf`, `mavinject`, `hh`, `forfiles`, `pcalua`, `ieexec`, `xwizard`, `msdt`,
  `wsl`, `csc`, `vbc`, `jsc`, `ilasm`, `esentutl`, `makecab`, `extrac32`, `expand`, `plink`,
  `frpc`, `ligolo-ng` and `desktopimgdownldr`.
- Evidence fixture `lolbin`: living-off-the-land binaries and .NET on a Windows host.

### Fixed

- The PowerShell parser reports a native command written as a bare name: at the start of a
  statement, after the call operator, on the right of an assignment, inside a script block, as the
  target of `Start-Process` and in the arguments of `Process.Start`. It reported one only when
  the name ended in `.exe`.
- A command that launches another is followed: `cmd /c`, an inline `powershell -Command`,
  `schtasks /tr`, `forfiles /c`, `wmic process call create`, `start` and `call`.
- The PowerShell parser reads no command from a here-string or a block comment.
- A word ending in `.exe` is no longer a tool when it is part of an address, the file an output
  option names, or a path built from a variable.
- A command line in a log that has a drive path, an `.exe` or a slash switch is read as a cmd.exe
  command line, so the command a scheduled task runs is found.

### Changed

- `certutil`, `bitsadmin`, `start-bitstransfer` and `reg` have no tactic of their own: the
  activity on the line gives one (`FileDownload`, `CertificateExport`, `RunKeyPersistence`,
  `RegistryQuery` and others). `certutil` was always CredentialAccess, `bitsadmin` always
  Exfiltration and `reg` always Discovery.
- `ngrok`, `chisel` and `cloudflared` are CommandAndControl; they were Exfiltration.

## [0.2.0] - 2026-11-16

### Added

- Activities: `internal/activity` and its data file `activities.json` name what a line of
  evidence does, whichever command carried it: `GlobalAdministratorAssignment`, `RoleAssignment`,
  `AppRoleAssignment`, `AppCredentialAddition`, `TokenRequest`, `GraphDirectoryEnumeration`,
  `MailboxAccess`, `TeamsMessageAccess`, `SharePointEnumeration`, `KeyVaultSecretRead`,
  `KeyVaultKeyUnwrap`, `KeyVaultKeyEnumeration` and `AzureResourceEnumeration`. An address built
  from a variable or by concatenation and a command continued over lines are recognised (#6).
- `trace list`: the ACTIVITIES column, and a step's tactics include those of its activities.
- `finding list`: one row per activity and the selector `-activity`.
- `report list`: `activities` and one row per activity with the number of lines that show it.
- Tactics `InitialAccess` and `PrivilegeEscalation` in `tactics.json`.
- A watchlist entry that is an address range, such as `144.172.64.0/24`, matches every address
  inside it, in a JSON watchlist and in a STIX bundle.
- `--recursive` for `finding list` and `report list`.
- Evidence fixture `entra`: an agent's run against Entra ID, Microsoft Graph and Key Vault.

### Fixed

- The bash parser reads a command continued with a backslash as one command; a later line of it
  is no longer reported as a tool.
- The bash parser no longer reports a word of a `for` list as a tool.

### Changed

- A raw Graph, Key Vault or Azure call still carries the tactic of its command (`curl` and
  `Invoke-RestMethod` are Exfiltration), and now also the tactics of what it does.

## [0.1.0] - 2026-11-16

### Added

- Workflow `release.yml`: run by hand on `main` with a version, it tests on Windows, builds
  `slopmop-<version>-windows-amd64.exe`, runs that file against a fixture and publishes it with its
  SHA-256 as a GitHub release whose notes are the version's section of this file.
- CI job `platform`: the tests and the integration test of the built binary run on Windows and
  macOS, and `all_green` requires it.
- `make cross` also builds windows/arm64 and darwin/amd64.
- Structured report parsing in `trace list`: JSON (and JSON Lines), XML and HTML outputs are decoded
  before indicators are extracted, and the commands they record fill the TOOLS, TACTICS and
  TRANSFORMS columns (#8).
- Package `internal/structured` and its data file `formats.json`, embedded and validated at load.
- `--intelfile` accepts a STIX 2.1 bundle: the literals in the patterns of its indicator objects
  become watchlist entries.
- Extensions `.jsonl`, `.ndjson`, `.html` and `.htm` recognised as output role in the inventory.
- `parse.ExtractCommand`, which chooses the shell of a command line found outside a script.
- Python script parsing: `.py` files and files with a Python shebang take the `script` role, and
  `trace list` extracts their imports, variables, file reads and writes, transforms, network and
  process calls, and the commands those process calls run. The Python calls are classified in
  `tactics.json`.
- `--recursive` switch, short form `-r`, for `file list` and `trace list`: reads the sub-folders of
  the input directory, 16 levels down, and names each file by its path below that directory. A
  sub-folder that is deeper or unreadable is named in an error after the rows. Closes #9.
- Switch flag kind in the grammar: `cli.Spec.Switches` declares a double-dash flag without a value
  and its one-letter short form.
- `finding list --inputdir <folder>`: one finding per distinct indicator and per tactic, with
  severity, contributing files and, with `--intelfile`, attribution. Selectors `-indicator` and
  `-tactic`.
- `report list --inputdir <folder>`: summary metrics of an analysis: files, scripts, outputs,
  distinct indicators in total and by type, distinct tactics and, with `--intelfile`, intel hits.
- `campaign list --intelfile <file>`: the distinct attributions in a watchlist with their entry
  counts.
- A `severity` of `low`, `medium` or `high` for each tactic in `internal/tactic/tactics.json`.
- `--intelfile <file>` parameter for `trace list`: loads a JSON watchlist of known indicators and
  matches them against extracted IoCs, showing attributions in the new INTEL column.
- Package `internal/intel` for loading and matching threat intelligence watchlists.
- Cloud commands in `tactics.json`: Entra ID, Microsoft Graph, Azure, Key Vault and Exchange Online
  cmdlets for audit-log discovery, Key Vault backup, application and federation persistence,
  audit evasion and mailbox collection.
- Indicator types `GUID`, `GraphEndpoint`, `AzureManagementEndpoint`, `EntraLoginEndpoint`,
  `KeyVaultEndpoint` and `OAuthScope` in `indicators.json`. A Microsoft endpoint is reported under
  its own type, not as `URL`, and a lookalike host is not reported as an endpoint.
- Go module `github.com/get-sybers/slopmop` with the command `slopmop`.
- Command grammar `slopmop NOUN VERB [selectors] [--params] [output flags] [positional]` with
  enforced flag prefixes, generated help and exit codes 0, 1 and 2.
- `file list --inputdir <folder>`: the inventory of the input directory with role, size, line
  count, modified time, SHA-256, file-name timestamp and note. `--inputdir` is required.
- Output views: default, `-o wide`, `-o json`, `-q`, `--no-headers`, `--tz local|utc`, with evidence
  text escaped before it reaches a terminal.
- Data files `internal/command/nouns.json` and `internal/inventory/roles.json`, embedded and
  validated at load.
- Evidence fixtures `bash` and `powershell` with their modified-time manifests.
- `make conform` gate, the structural lint with its regression test, the pinned golangci-lint
  build and `make upgrade`.
- CI workflow with `conform`, `vuln` and `all_green`, and Dependabot for GitHub Actions and Go modules.
- Documents: command grammar, output schema, architecture, conformance, and `AGENTS.md`.
- MIT licence in `LICENSE`, declared in `README.md` and checked by the structural lint.
- `trace list --inputdir <folder>`: timeline reconstruction of AI agent scripts, with command
  extraction, MITRE ATT&CK tactic classification, security indicator extraction and output linking.
- Data files `internal/tactic/tactics.json` (8 ATT&CK tactics) and `internal/indicator/indicators.json`
  (11 indicator patterns), embedded and validated at load.
- Packages `internal/parse` (bash and PowerShell script parsing), `internal/tactic` (command
  classification), `internal/indicator` (IoC extraction) and `internal/trace` (timeline builder).
- Transforms in `trace list`: Base64, GZip, Deflate, AES and other .NET cryptography,
  XOR, hex encoding, string manipulation, `-EncodedCommand` and `SecureString` in PowerShell;
  base64, xxd, gzip, openssl and related tools in bash. TRANSFORMS column in trace output.
- Staging file extensions `.b64`, `.gz`, `.bin`, `.cmd`, `.ses`, `.enc`, `.dat` and `.raw` recognised
  as output role in the inventory.
- Indicator patterns `Base64Blob` and `EncodedCommand` (13 patterns total).
- PowerShell staging fixture `step06_stage.ps1` with `.b64`, `.ses` and `.cmd` output files.

### Fixed

- A tool named by a path keeps one name on every operating system: the parsers split a path at
  either separator themselves (`parse.BaseName`), where `filepath.Base` gave `nmap.exe` on Windows
  and the whole of `C:\Tools\nmap.exe` elsewhere.
- The bash parser no longer treats a here-string (`<<<`) or an arithmetic shift (`$((1 << 4))`) as
  a here-doc, which skipped the rest of the script.
- PowerShell cmdlet matching is now case-insensitive.
- Transform labels are consistent across parsers (`GZip`, `Deflate` instead of `gzipstream`,
  `deflatestream`).
- `-e` and `-ec` abbreviations for `-EncodedCommand` are now read.
- IPv4 indicator pattern has word boundaries and rejects trailing octets (`1.2.3.4.5`).
- Domain indicator pattern rejects .NET namespaces (`System.IO`, `$obj.Count`).
- `trace list` output linking compares by base name, so directory-prefixed writes match.
- Each script is parsed once per `trace list` instead of twice.
- `-o json` and `-o wide` output for `trace list` is no longer truncated.

### Changed

- Helpers shared by the bash and PowerShell parsers live in `internal/parse/helpers.go`.
- Indicator patterns support an optional `not_followed_by` field for boundary checks.
