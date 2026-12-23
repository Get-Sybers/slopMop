# Command grammar

`slopmop -inputdir <folder> VERB [section ...] [options]`

One sentence governs the rest: **an option names its value, a verb says what to do with the
folder, and the bare words after the verb choose what the verb prints.**

## 1. Verbs

| Verb | Meaning |
| --- | --- |
| `report` | reads the folder and everything below it, runs nothing, prints the report and saves it |

The verbs, their sections, their options and the files they save are declared in
`internal/command/commands.json`. Help and registration are built from that file. A verb that is
declared without an implementation, or implemented without a declaration, stops the program at
start.

## 2. Options

| Option | Value | Meaning |
| --- | --- | --- |
| `-inputdir` | `<folder>` | the folder of scripts and outputs to read; `report` requires it |
| `-m` | `<image>` | a disk image or a UAC collection that holds the folder; `-inputdir` then names a folder in it |
| `-intelfile` | `<file>` | a watchlist, JSON or STIX 2.1, to attribute the indicators to |
| `-outdir` | `<folder>` | where the output is saved |
| `-cores` | a percentage, 1 to 100 | how much of the processors of this machine the run may use; all of them when not given |
| `-memory` | a percentage, 1 to 100 | how much of the memory of this machine the run tries to stay within; 75 when not given |
| `-progress` | `shown` or `hidden` | whether the run says what it is doing as it goes; `shown` on a terminal when not given |
| `-start` | a day, or a day and a time | reads only the files of this time or later; alone, it looks forward from this time |
| `-stop` | a day, or a day and a time | reads only the files of this time or earlier, a day alone counted to its end; alone, it looks back from this time |

- An option is written with one dash or two, and its value follows as the next argument or after
  `=`: `-inputdir case42`, `--inputdir case42`, `-inputdir=case42`.
- Every option takes a value, so the argument after an option is its value whatever it looks like.
- An option stands before the verb or after it. An option given twice is an error. `--` ends the
  options.
- There is no default input folder and nothing is remembered between runs, so a command line
  states its own input in full.
- `-m` is the one option of a single letter. With it the folder of `-inputdir` is one in the
  image, as section 5 sets out, and not one of the machine of the run.

## 3. Sections

The bare words after `report` name sections of the report. No word means every section.

| Section | Holds |
| --- | --- |
| `summary` | the counts |
| `tactics` | each tactic the files show, most severe first, with its ATT&CK and ATLAS identifiers and the intents that show it |
| `timeline` | what was done, in order of time: a block for each intent i\<number\>, with the frameworks whose form its identifier has, or for each period where no file names an intent, with each ATT&CK technique its files show and the tactic and ATLAS technique that follow from it |
| `findings` | each activity, most severe first, with the lines that show it |
| `targeted` | the addresses, hostnames and emails the scripts name outright, and what the activities acted on |
| `exposure` | the passwords, usernames, emails, tenants, SSH keys, API keys, applications, cloud resources, devices and addresses the files hold, and what is of Microsoft 365 and of Google Cloud |
| `impact` | what the findings mean, with the exposed accounts and credentials each concerns |
| `remediation` | what to do about them, most urgent first, with the exposed accounts and credentials each concerns |
| `mitigation` | what MITRE ATT&CK and ATLAS say prevents the techniques found, with the exposed accounts and credentials each concerns |

The sections print in the order of the table, whatever order they are named in.

## 4. What report does

- It reads every file in the input folder and in its sub-folders, 16 levels down, and analyses them
  once. Nothing in the folder is run and nothing is written to it.
- It prints the sections named, as the [output schema](02-Output-Schema.md) describes.
- It saves the report with every section, whichever were named, as plain text, Markdown and
  HTML: `report.txt`, `report.md` and `report.html`.
- It saves each class of the output schema: `files.csv`, `intents.csv`, `findings.csv` and
  `exposure.csv` as CSV, and `trace.json`, `findings.json`, `targeted.json` and `report.json` as
  JSON. The findings are saved both ways.
- It saves the database of the run, `knowledge.db`: what it read from each file, as the
  [output schema](02-Output-Schema.md) sets out. The run writes to it as it reads, in the output
  folder, and holds no more of the evidence in memory than the files it is reading.
- A file of an earlier run is replaced. The last lines of the output name the folder.
- Nothing is written outside the output folder, apart from the folders above it that are
  missing and are made. Each saved file is made new in the folder: a link that stands under one
  of the names is replaced by the file, and what it led to, in the evidence or anywhere else, is
  left as it was.
- A secret is written as it stands in the evidence in everything it prints and saves: in the
  exposure, in a command quoted as evidence and among the indicators. No option hides it.
- `-cores` and `-memory` take a percentage of the machine the run is on, with or without the
  sign: `-cores 50` is half of its processors, and never fewer than one. Neither changes anything
  the run writes.
- The memory limit is one the run works to keep: it frees what it no longer needs sooner as it
  nears the limit. What a folder needs in order to be analysed, the run still takes.
- `-start` and `-stop` set a window of time. Given together they bound it on both sides. `-start`
  alone looks forward: every file of that time or later is read. `-stop` alone looks back: every
  file of that time or earlier is read.
- A file whose time is outside the window is not hashed, not analysed and in no saved file. The
  time of a file is the one the timeline places it at: the time in its name, or else when it was
  last modified. A time written inside a file plays no part, with one exception.
- A web-server log is in the window by the times of its requests, not by the time of its file.
  Of a file whose time is outside the window the first 64 KiB are read, to see whether it is
  such a log; a log is read whatever the time of its file. Of every log that is read, the
  requests whose own time is in the window are read, and one outside it, or with no time, is not.
- A time is a day, `2026-10-22`, or a day and a time, `2026-10-22T09:30` or
  `2026-10-22T09:30:00Z`. It is UTC unless it names a zone, `2026-10-22T11:30:00+02:00`. A day
  alone is the whole day: `-start` begins at its first instant and `-stop` ends at its last, so
  `-start 2026-10-22 -stop 2026-10-22` is that one day. Both ends are counted in.
- A file whose name gives a day and no time is in the window when any part of that day is. A
  file with no time at all is outside every window.
- The summary of a run with a window has the row `left out`: how many files were outside it, and
  what the window left out. A report made with a window always says so. Where a log holds
  requests outside the window, the row `requests left out` counts them.
- A run says what it is doing on standard error, never on standard output: the stage it is in
  of five, how many of the files or of the saved files are done, how long the stage has lasted
  and, once one has taken two seconds, the file it has been at for longest:
  `[2/5] analysing the files  137 of 200  12s  on audit_20261022.jsonl 9s`.
- On a terminal that is one line, written over as the run goes on and taken off before the
  report is printed. Where standard error is not a terminal nothing is said, unless
  `-progress shown` asks for it: a line is then written when a stage begins and every ten
  seconds while it lasts. `-progress hidden` says nothing on a terminal either.
- The output folder is `slopmop-<name of the input folder>` in the current directory. When the
  current directory is the input folder or inside it, the output folder is made beside the input
  folder. `-outdir <folder>` names another, which is made when it is missing. A drive that is
  read whole gives its letter for the name: `slopmop-E`.
- An output folder inside the input folder is refused before anything is read. A folder is
  inside by where it is: symbolic links are resolved, a second name for the input folder counts
  as the input folder, and a folder on another drive is never inside.
- When the output cannot be written, the report still prints, and the command then fails with exit
  code 1.
- A sub-folder that is deeper than 16 levels or cannot be read is left out: the report prints and
  is saved, then the command fails with exit code 1 and an error that names each such folder.
- A web-server log that holds more than 1,000,000 requests is read to its millionth request: the
  report prints and is saved, then the command fails with exit code 1 and an error that names
  each such log and how many of its requests were read.

## 5. Images

`-m <image>` reads the folder from a disk image, or from the archive of a UAC collection, through
[gomount](https://github.com/Get-Sybers/gomount). Every other option, the verb and the sections
are as they are without it.

- The image is opened read-only, in the process of the run. Nothing is mounted, no privilege is
  asked for, and nothing is written into the image or beside it. A collection that is a gzipped
  tar is unpacked once into the folder for temporary files of the system, and the copy is taken
  away when the run ends.
- The container is told by what it holds, never by its name: E01 and Ex01, raw, VMDK, VHDX, VHD,
  QCOW2, VDI, DMG, a sparse image or bundle, and the tar, gzipped tar or zip that the Unix-like
  Artifacts Collector writes.
- The volumes are those of its partitions (MBR, GPT, Apple Partition Map), of its LVM2 volume
  groups and of its APFS containers, or the one file system of a disk without a table. NTFS,
  ext2, ext3, ext4, XFS, vfat, APFS and HFS+ are read. A collection has two volumes: `[root]`,
  the files of the host, and `uac`, what the collector wrote beside them.
- A volume has the name of its place in the image: `p1` for the first partition, `vg/lv` for a
  logical volume, `p2/apfs1` for a volume of an APFS container, `disk` for a disk without a
  table.
- `-inputdir` names the folder in the image, from the root of a volume: `/srv/work`,
  `\Users\bob\Downloads`. Either slash separates its parts, the first is optional, and case
  is not regarded. `/` is the whole of every volume.
- A part of the folder may hold the wildcards `*`, `?` and `[...]`, and a part `**` stands for
  any number of folders: `/Users/*/Downloads`, `/home/**/tasks`. Each folder that fits is read
  with all below it, 16 levels down. A file outside them is not opened.
- The folder is looked for in every volume. A name and a colon before it keep the run to one
  volume: `p2:/Users/bob`, `vg0/root:/tmp`, `[root]:/tmp`. The letter of a drive there,
  `C:\Users\bob`, names no volume and is left out.
- A file has the path its volume gives it, without the first slash: `srv/work/recon.sh`. When
  more than one volume holds the folder, the name of the volume stands before the path:
  `p1/srv/work/recon.sh`.
- The times of a file are those its volume keeps: when it was made, last modified, last changed
  and last read. A file that was made on the volume after it was last modified was brought
  there: the timeline, and `-start` and `-stop`, place it when it was made there, unless its
  name gives a time.
- A link, a special file, a deleted file and the files NTFS keeps for itself, `$MFT` and the
  rest of its first 16 records, are not read.
- The summary has the row `volumes`: how many volumes were read, and each volume of the image
  with its file system, or with why it was not read.
- A volume that holds no file system gomount knows is named there and no more. A volume whose
  file system is known and cannot be read is named there too: the rest of the image is read,
  the report prints and is saved, then the command fails with exit code 1 and an error that
  names each such volume.
- A folder of NTFS can name a file whose own record cannot be read. The file is listed with the
  note `unreadable`, and a folder so named is one of the folders not read. The row `volumes`
  says how many such entries a volume has, `p2 ntfs with 3 of its entries not read`, and the
  command fails with exit code 1 after the report is printed and saved, with an error that
  names the volume and the number.
- The output folder is `slopmop-<name of the image>` in the current directory.

## 6. Works

| Command | What it does |
| --- | --- |
| `slopmop -inputdir case42/ai_workdir report` | prints and saves the whole report |
| `slopmop -inputdir case42/ai_workdir report impact remediation` | prints two sections; saves the whole report |
| `slopmop -inputdir case42/ai_workdir report -intelfile watchlist.json` | the whole report, with the watchlist matches |
| `slopmop -inputdir case42/ai_workdir report -outdir reports/case42` | the whole report, saved to `reports/case42` |
| `slopmop -inputdir case42/ai_workdir report -progress shown 2> run.log` | the whole report, with a line for each stage in `run.log` |
| `slopmop -inputdir case42/ai_workdir report -start 2026-10-22 -stop 2026-10-23` | the report of the files of those two days |
| `slopmop -inputdir case42/ai_workdir report -start 2026-10-22T09:30` | looks forward: the report of the files from half past nine UTC on |
| `slopmop -inputdir case42/ai_workdir report -stop 2026-10-22T09:30` | looks back: the report of the files up to half past nine UTC |
| `slopmop --inputdir=case42/ai_workdir report` | the same as the first, in the other spelling |
| `slopmop -m host7.E01 -inputdir /Users/bob/ai_workdir report` | the whole report of that folder of the image, saved to `slopmop-host7.E01` |
| `slopmop -m host7.E01 -inputdir '/Users/*/Downloads' report -start 2026-10-22` | the report of what landed in every user's downloads from that day on |
| `slopmop -m host7.vmdk -inputdir 'p3:/tmp' report` | the report of `/tmp` of the third partition alone |
| `slopmop -m uac-web01-linux-20261022.tar.gz -inputdir /tmp report` | the report of `/tmp` of the host a collection is of |

## 7. Fails

| Command | Error |
| --- | --- |
| `slopmop -inputdir case42` | `slopmop needs a verb (verbs: report)` |
| `slopmop -inputdir case42 list` | `unknown verb "list" (verbs: report)` |
| `slopmop report` | `report needs -inputdir <folder>` |
| `slopmop report -inputdir` | `-inputdir needs a value <folder>` |
| `slopmop -inputdir a -inputdir b report` | `-inputdir given more than once` |
| `slopmop -inputdir case42 report bogus` | `report has no section "bogus" (sections: summary, tactics, timeline, findings, targeted, exposure, impact, remediation, mitigation)` |
| `slopmop -inputdir case42 report -o json` | `unknown option -o (options: -inputdir <folder>, -m <image>, -intelfile <file>, -outdir <folder>, -cores <percent>, -memory <percent>, -progress shown\|hidden, -start <time>, -stop <time>)` |
| `slopmop -inputdir case42 report -cores 0` | `-cores takes a percentage from 1 to 100, not "0"` |
| `slopmop -inputdir case42 report -progress loud` | `-progress takes shown or hidden, not "loud"` |
| `slopmop -inputdir case42 report -start yesterday` | `-start takes a day or a day and a time, such as 2026-10-22 or 2026-10-22T09:30:00Z, not "yesterday"` |
| `slopmop -inputdir case42 report -start 2026-10-23 -stop 2026-10-22` | `-stop 2026-10-22 is before -start 2026-10-23` |
| `slopmop -inputdir case42/missing report` | `not a folder: open case42/missing: no such file or directory` |
| `slopmop -inputdir case42 report -outdir case42/out` | `-outdir is inside the folder that is read; the evidence is never written to` |
| `slopmop -m host7.E01 report` | `report needs -inputdir <folder>` |
| `slopmop -m notes.txt -inputdir / report` | `not an image: no partition, file system or collection is recognised in it` |
| `slopmop -m host7.E01 -inputdir /srv/work report` | `not a folder: no volume of the image holds /srv/work (volumes: p1 vfat without the folder, p2 ntfs without the folder)` |
| `slopmop -m host7.E01 -inputdir '/Users/[ab' report` | `-inputdir names no folders of an image: "[ab": syntax error in pattern` |

## 8. Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success, including requested help |
| 1 | the command ran and failed |
| 2 | usage error: the command line does not fit the grammar |

Errors go to standard error as `error: <message>`. A message that carries a file name from the
evidence is escaped as described in the [output schema](02-Output-Schema.md), and so is a file
name in the line that says what the run is doing.

## 9. Help

Help is written for the point the command line has come to. `-h`, `-help`, `--help` or the word
`help`, put anywhere on a line, prints what the line holds so far and what can follow it, and runs
nothing. It is generated from the registered verbs, so it cannot drift from the parser.

| Line so far | Help says |
| --- | --- |
| `slopmop --help`, or `slopmop` alone | the verbs and the options |
| `slopmop -inputdir --help` | the value the option takes |
| `slopmop -inputdir <folder> --help` | what was given, and the verbs to add |
| `slopmop -inputdir <folder> report --help` | what was given, the sections, and the options left to add |
| `slopmop -inputdir <folder> report impact --help` | the sections chosen and those left to add |
| `slopmop report --help` | the same as with a folder, and that `-inputdir` is still needed |

- `so far:` repeats the line. A value that holds a space or a character that is not printable is
  shown quoted.
- `given:` lists the options that have a value. `still needed:` lists the required options that
  are missing. The other blocks list what can be added: verbs, sections and options.
- `problems:` names what does not fit: an unknown verb, section or option, or an option given
  twice. Help is not an error, so the exit code is 0.
- `next:` is a line to type to see the help of the next point. `run:` is the command itself; it
  is shown once nothing is missing and nothing is wrong. Both leave out what was wrong, and write
  the line in the order of the usage line.
- A help flag where the value of an option belongs asks about that option. The word `help` there
  is the value, and so is anything after `=`: `-inputdir help`, `-inputdir=--help`.

```text
$ slopmop -inputdir case42 --help
usage: slopmop -inputdir <folder> VERB [section ...] [options]
so far: slopmop -inputdir case42

given:
  -inputdir case42        the folder of scripts and outputs to read

add a verb:
  report                  reads the folder and everything below it, runs nothing, prints the report and saves it

options you can add (one dash or two; each takes a value):
  -m <image>              a disk image or a UAC collection to read the folder from, read-only and never mounted; -inputdir then names a folder in it
  -intelfile <file>       a watchlist, JSON or STIX 2.1, to attribute the indicators to
  -outdir <folder>        where the output is saved; slopmop-<name> in the current directory when not given
  -cores <percent>        how much of the processors of this machine the run may use, 1 to 100; all of them when not given
  -memory <percent>       how much of the memory of this machine the run tries to stay within, 1 to 100; 75 when not given
  -progress shown|hidden  whether the run says what it is doing as it goes, on the error stream; shown on a terminal when not given
  -start <time>           reads only the files of this time or later, such as 2026-10-22 or 2026-10-22T09:30:00Z; alone, it looks forward from this time
  -stop <time>            reads only the files of this time or earlier, a day alone counted to its end; alone, it looks back from this time

next: slopmop -inputdir case42 report --help
```

```text
$ slopmop -inputdir case42 report impact --help
usage: slopmop -inputdir <folder> report [section ...] [-m <image>] [-intelfile <file>] [-outdir <folder>] [-cores <percent>] [-memory <percent>] [-progress shown|hidden] [-start <time>] [-stop <time>]
reads the folder and everything below it, runs nothing, prints the report and saves it
so far: slopmop -inputdir case42 report impact

given:
  -inputdir case42        the folder of scripts and outputs to read

sections chosen:
  impact                  what the findings mean, with the exposed accounts and credentials each concerns

sections you can add:
  summary                 the counts
  tactics                 each tactic the files show, most severe first, with its ATT&CK and ATLAS identifiers and the intents that show it
  timeline                what was done, in order of time: a block for each intent i<number>, with the frameworks whose form its identifier has, or for each period where no file names an intent, with each ATT&CK technique its files show and the tactic and ATLAS technique that follow from it
  findings                each activity, most severe first, with the lines that show it
  targeted                what the scripts name and what activities acted on
  exposure                the passwords, usernames, emails, tenants, SSH keys, API keys, applications, cloud resources, devices and addresses the files hold, and what is of Microsoft 365 and of Google Cloud
  remediation             what to do about them, most urgent first, with the exposed accounts and credentials each concerns
  mitigation              what MITRE ATT&CK and ATLAS say prevents the techniques found, with the exposed accounts and credentials each concerns

options you can add (one dash or two; each takes a value):
  -m <image>              a disk image or a UAC collection to read the folder from, read-only and never mounted; -inputdir then names a folder in it
  -intelfile <file>       a watchlist, JSON or STIX 2.1, to attribute the indicators to
  -outdir <folder>        where the output is saved; slopmop-<name> in the current directory when not given
  -cores <percent>        how much of the processors of this machine the run may use, 1 to 100; all of them when not given
  -memory <percent>       how much of the memory of this machine the run tries to stay within, 1 to 100; 75 when not given
  -progress shown|hidden  whether the run says what it is doing as it goes, on the error stream; shown on a terminal when not given
  -start <time>           reads only the files of this time or later, such as 2026-10-22 or 2026-10-22T09:30:00Z; alone, it looks forward from this time
  -stop <time>            reads only the files of this time or earlier, a day alone counted to its end; alone, it looks back from this time

next: slopmop -inputdir case42 report impact summary --help
run:  slopmop -inputdir case42 report impact
```
