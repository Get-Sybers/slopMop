# Agent and contributor guide

Read this before changing anything. These rules bind every contributor and every AI agent.

## Rules

1. **Branches are deleted when merged.** The author of a merged branch deletes it.
2. **Comments in code are minimal and concise.** A comment gives a reason the code cannot. No
   banner comments, no comment that restates the code, no block longer than three lines.
   `make structlint` rejects a longer block.
3. **Docs state fact only.** A document describes what the repository does now, in the present
   tense. No plan, status, intention or history. `make structlint` rejects plan and status wording
   and tick boxes in `README.md`, `AGENTS.md` and `docs/`.
4. **Changes are tracked in `CHANGELOG.md` and nowhere else.** Every change adds a line under
   `## [Unreleased]`. No tracking marker in code, no progress note in a document.
5. **slopMop follows what a framework leaves behind.** It reads the scripts an agent wrote, the
   outputs they produced and the quirks of the framework that made them, such as an intent
   identifier. It does not reach for the traditional artefacts of a host: no change adds a reader
   of an event log, an audit trail or the record of a sensor. A web-server log is the one
   exception.
6. **A framework is read from where an investigator stands.** Cairn runs on the attacker's own
   infrastructure, which an investigator never holds. Of Cairn, only what is visible on the
   victim's machine is an input: what a worker left there and what the web-server log records.
   Nothing that exists only on the host that runs Cairn is an input, a fixture or a pattern.
7. **slopMop traces; it raises no alert.** It explains evidence after the fact: what was done, in
   what order and to what. It is no detection tool, and what it names in a line is an activity.
8. **A web-server log takes the time of each entry, never that of its file.** Everything else that
   is a file takes the time of the file, and no line of it has a time of its own.
9. **A run opens what it needs when it needs it, and keeps what it reads in its database.** No
   change makes a run hold the text of every file, or every indicator, in memory at once. A file is read,
   analysed and let go of; what is read from it goes to `internal/store`, for every framework
   alike, and a step that needs a file again opens it again.

## Before a commit

```sh
make conform
```

The gate is described in [docs/04-Conformance.md](docs/04-Conformance.md). Nothing merges red.

## Where things live

| To change | Edit |
| --- | --- |
| a verb, an option, a section, a saved file or a column | `internal/command/commands.json`, then the verb's implementation |
| what an activity acts on | the `subjects` of the activity in `internal/activity/activities.json` |
| an activity that counts only in a file of a given name | the `file` of the activity in `internal/activity/activities.json` |
| what a column of the findings lists | the `entities` of the `finding` class in `internal/command/commands.json` |
| a kind of exposure or a rule that finds one | `internal/exposure/exposures.json` |
| a known tool, the addresses that sign it, the user agent it sends by default, or a name a protocol writes as an address | `internal/tooling/tools.json` |
| how a framework writes an intent identifier, or where a path names one | `internal/intent/paths.json` |
| how a script reads a field of a request by its name | `internal/vars/fields.json` |
| how a request injects code into a page a server compiles, how that code is written, or how it starts a program | `internal/injection/injections.json` |
| a role, its extensions or shebang patterns | `internal/inventory/roles.json` |
| the grammar or an error message | `internal/cli` and [docs/01-Command-Grammar.md](docs/01-Command-Grammar.md) |
| how a value prints | `internal/render` and [docs/02-Output-Schema.md](docs/02-Output-Schema.md) |
| how evidence is read | `internal/inventory` and [docs/03-Architecture.md](docs/03-Architecture.md) |
| how an image and its volumes are read | `internal/volume` and [docs/03-Architecture.md](docs/03-Architecture.md) |
| what a run keeps in its database, or a table or a column of `knowledge.db` | `internal/store/schema.sql`, then `internal/store` and section 8 of [docs/02-Output-Schema.md](docs/02-Output-Schema.md) |
| what a run holds in memory, and when a file is opened again | `internal/command/analysis.go`, `internal/inventory` and [docs/03-Architecture.md](docs/03-Architecture.md) |
| how a web-server log is read | `internal/weblog` and [docs/03-Architecture.md](docs/03-Architecture.md) |
| a reason by which HTTP.sys says it answered a request itself | `internal/weblog/reasons.json` |
| an activity of the requests a server refused | the `refused` of the activity in `internal/activity/activities.json` |
| how a request is tied to the files it uses, or dated | `internal/trace/asked.go` and [docs/03-Architecture.md](docs/03-Architecture.md) |
| how injected code is tied to the files that hold it and the files its commands write | `internal/trace/injected.go` and [docs/03-Architecture.md](docs/03-Architecture.md) |
| an image fixture | `scripts/image.sh`, then `make golden-update` |
| the fixture `nemesiis` | `scripts/nemesiis.py`, then `make golden-update` |
| a golden file | `make golden-update`, then read the diff |
| a linter or Go version | `.pre-commit-config.yaml`, `go.mod` |
| a research document | read [docs/research/research-rules.md](docs/research/research-rules.md) in full, then the `trace-back.md` of the framework's folder |

## Code

- Go standard: `docs/04-Go-Standards.md` in the VelociSacci repository.
- A static table is a data file, embedded and validated at load, never a literal in a `.go` file.
- Names state the work: `Read`, `Load`, `Check`, `List`, `Run`, `Classify`. No `Get` and no
  `Detect`: slopMop reads and names, rule 7.
- Tests use the standard library only, are table-driven, and compare with golden files.
- Evidence is attacker-controlled text. It is never executed, never written to, and escaped before
  it reaches a terminal.
- British spelling in prose and comments.
