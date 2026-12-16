# Research template

The files of a folder under `docs/research/<framework>/`, and the rules that go with them. A
folder is made by copying the five named documents of this one, and one report document for each
published source that needs one, and by filling each. `scripts/researchlint.sh` holds every folder
to this one. The rules of a research document stand in
[`research-rules.md`](../research-rules.md), read in full before a document is written or changed.

## 1. The files

| File | Holds | What no other file holds |
| --- | --- | --- |
| `framework.md` | The machine from the attacker's side, read in its source: how a goal becomes units of work, how a worker reaches a target, what the prompts and skills teach, what marks the framework on the host that runs it, and how checkouts differ. | The mechanism an entry of `indicators.md` names as its cause, and the host that runs the framework, kept apart from the victim. Steps 1 and 3 of the method. |
| `indicators.md` | What the victim sees, one entry for each observable in the form of section 4 of the rules, and what cannot be traced back. | The tie from an observable to its cause. Steps 2 and 4 of the method. It is the document a reader opens first. |
| `incidents.md` | The evidence that incident reports note, incident by incident, and one table of it across all of them. | What was seen in the wild and who published it: victims, scale, the chain of each intrusion, and the indicators of one operator's infrastructure. |
| `tools.md` | Every tool the framework ships, prescribes or has built in, one row for each. | A tool's own facts: where the framework names it, the arguments the repository writes, its default behaviour read in the tool's own source, its maker's address, and what slopMop's tables name. |
| `cited-resources.md` | A rolling log of every source the folder cites, each summarised in at most two sentences. | What a source is: publisher, date, address and standing. Every other document names a source by its number here. |
| `report-<date-posted>-<source>.md` | What one published source states, section by section. | The whole of a source that holds more than the other documents carry: a teardown, a study, a set of detections. A folder holds none, one or many. |

A folder holds no `trace-back.md`. The document of sections 3 and 4 of the rules stands in
`indicators.md`, and each entry there names the section of `framework.md` or the table of
`tools.md` that holds its cause.

## 2. Where a fact stands

| Fact | Stands in |
| --- | --- |
| A skill or a prompt, and the technique it teaches | `framework.md`, section 3 |
| A stage of an intrusion: discovery, staging, exfiltration, clean-up | the entries of `indicators.md`, which run in the order of an intrusion |
| An identifier that carries from the plan into a value on a victim | `framework.md`, section 1; each published case in an entry of `indicators.md` |
| An encoding or a log format that carries evidence | `framework.md`, section 2; the field itself in the first part of an entry |
| A fixed string, a path or a port on the operator's host | `framework.md`, section 4 |
| A vulnerability a campaign exploits, and the request that triggers it | `framework.md`, sections 1 and 2 |
| An address, a domain, a hash or an account of one operator | `incidents.md`, under its incident |
| What a publisher's detection set, hunt or collection artifact holds | a report document |
| What a page is, the day it was retrieved and its SHA-256 | its entry in `cited-resources.md` |
| What slopMop reads of the framework's own records | `framework.md`, section 6 |
| Whether slopMop's tables name a tool | `tools.md`, the last column |

## 3. The rules of a folder

1. **A folder holds the files of section 1 and nothing else.** `framework.md`, `incidents.md`,
   `indicators.md`, `tools.md` and `cited-resources.md` stand in every folder.
2. **A report document is named for its source.** The name is `report-<date-posted>-<source>.md`:
   the day the source was posted as `YYYY-MM-DD`, then the publisher in lower-case letters, digits
   and hyphens, as in `report-2026-11-26-exaforce.md`. One document reports one source, and its
   `Sources` names the entry of that source.
3. **The `## ` headings of the four named documents are those of this folder, in the same order.**
   The parts beneath them follow the framework. A section with nothing to hold says so in one
   sentence.
4. **Every document but `cited-resources.md` opens and closes alike.** It opens with a title and
   two or three sentences on what it holds and what it was read from, and closes with
   `## Not confirmed` and `## Sources`. A row of `Sources` begins with the number of an entry of
   `cited-resources.md`. A file of slopMop is named by its path where it is cited and has no row.
5. **`cited-resources.md` is a rolling log.** A source is added at the end when a document first
   cites it, and an entry keeps its number. An entry is a heading `## <n>. <publisher>: <title>`,
   the four lines `**Publisher:**`, `**Date:**`, `**URL:**` and `**Standing:**`, and a summary of
   at most two sentences. A page that matters is kept as a source record by two more lines,
   `**Retrieved:**` and `**SHA-256:**`.
6. **A document names only sources that were read.** A source that was not reached is not cited,
   not listed and not mentioned, and a claim that only such a source carries is left out.
7. **An entry of `indicators.md` holds the seven parts of section 4 of the rules, in their order.**
   The part **What caused it** names `framework.md` or `tools.md`, so that the cause is read in
   one place. **Visible to the victim** begins with `yes`, `no` or `only`; **Condition and
   strength** holds `strong`, `medium` or `weak`; **Technique** holds an ATT&CK identifier or
   `none`. A part that is not known says `not known`.
8. **A table of tools and the consolidated table of incidents carry the columns of this folder's.**
9. **Text between `{{` and `}}` is a placeholder.** It says what stands in its place and is
   replaced; none is left in a folder. Everything else in a document of this folder is kept.

## 4. The lint

`make researchlint` runs `scripts/researchlint.sh`, which checks the rules of section 3 as far as
a script can. [docs/04-Conformance.md](../../04-Conformance.md) lists each check and the folders
it reads. `scripts/researchlint.sh . <folder>` checks one folder by name.
