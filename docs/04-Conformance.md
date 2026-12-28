# Conformance

One sentence governs the rest: **a change is ready when `make conform` is green, and CI runs the
same checks.**

## 1. The gate

`make conform` runs these in order and stops at the first failure.

| Target | Runs | Catches |
| --- | --- | --- |
| `fmt-check` | `gofmt -l` from the module's toolchain; `golangci-lint fmt --diff` | unformatted code, wrongly grouped imports |
| `vet` | `go vet -tags integration ./...` | suspicious constructs, including the integration test |
| `build` | `go build -o bin/slopmop ./cmd/slopmop` | a broken build |
| `test` | `go test -count=1 -shuffle=on -cover ./...` | failing or order-dependent tests |
| `integration` | `go test -count=1 -tags integration ./cmd/...` | the built binary, driven through `os/exec` |
| `tidy-check` | `go mod tidy -diff` | drift in `go.mod` or `go.sum` |
| `generate-check` | `go generate ./...`, then compares the tree | stale generated files |
| `cross` | `go build ./...` for windows/amd64, windows/arm64, darwin/amd64, darwin/arm64, linux/arm64 | a platform-specific break |
| `structlint` | `scripts/structlint.sh` | the structural rules of section 3 |
| `structlint-test` | the structural lint over `scripts/testdata/structlint/tree` | a lint that stops reporting; the output must equal `expected.txt` |
| `researchlint` | `scripts/researchlint.sh` | a research folder that departs from the template; section 4 |
| `researchlint-test` | the research lint over `scripts/testdata/researchlint/tree` | a lint that stops reporting; the output must equal `expected.txt` |
| `lint` | `golangci-lint config verify`, `golangci-lint run` | the linters of `.golangci.yml` |

The build runs with `CGO_ENABLED=0` and `GOWORK=off`.

## 2. Other targets

| Target | Does |
| --- | --- |
| `fmt` | formats the code |
| `tidy` | runs `go mod tidy` |
| `generate` | runs `go generate ./...` |
| `golden-update` | rewrites the golden files of every package whose tests use `internal/golden` |
| `tools` | builds the pinned golangci-lint into `.cache/bin` |
| `vuln` | runs govulncheck, pinned in the `Makefile`, against the database of the day; it needs the network, and CI runs it in the job `go` |
| `upgrade` | raises the Go directive and every dependency, then runs the gate |
| `clean` | removes `bin` and `.cache` |

## 3. Structural lint

`scripts/structlint.sh` checks what a compiler and golangci-lint do not.

- The module path is `github.com/get-sybers/<lower-case repo>` and the `go` directive has a patch component.
- A `replace` carries a reason and never names a sibling module. No assertion library is required directly.
- `package main` lives only under `cmd/<name>/`; `cmd/<name>/main.go` declares only `main` and `run` in at most 60 lines.
- No function is named `Get...` or `get...`.
- No two files are byte-identical. Every JSON data file under `internal/` or `cmd/` is embedded by its package.
- `LICENSE` is the MIT licence and `README.md` declares the same identifier.
- `LICENSE`, `README.md`, `CHANGELOG.md`, `AGENTS.md`, `Makefile`, `.gitignore` and `.golangci.yml` exist; the Makefile has the uniform targets; the changelog has `## [Unreleased]`.
- No tracking marker stands in code, scripts, configuration or docs.
- `README.md`, `AGENTS.md` and `docs/*.md` hold no plan or status wording and no tick boxes. Fenced blocks and code spans are exempt.
- No run of more than three full-line comments stands in Go, shell, YAML or the Makefile.

Paths under a `testdata` directory are exempt from every check.

## 4. Research lint

`scripts/researchlint.sh` holds each folder under `docs/research/` to `docs/research/Template`,
whose `README.md` states the rules.

- A folder holds `framework.md`, `incidents.md`, `indicators.md`, `tools.md` and
  `cited-resources.md`, and beside them only reports named `report-<YYYY-MM-DD>-<source>.md`.
- The `## ` headings of the four named documents are those of the template, in its order.
- Every document begins with a title and an opening paragraph. Every document but
  `cited-resources.md` closes with `## Not confirmed` and `## Sources`, and each row of `Sources`
  begins with the number of an entry of `cited-resources.md`.
- The entries of `cited-resources.md` are numbered in sequence. Each is headed
  `## <n>. <publisher>: <title>`, carries `**Publisher:**`, `**Date:**`, `**URL:**` and
  `**Standing:**` in that order, then `**Retrieved:**` and `**SHA-256:**` where it has them, and
  a summary of at most two sentences.
- The date in the name of a report is the date of an entry its `Sources` names.
- Each `####` entry of section 1 of `indicators.md` holds the seven parts of section 4 of
  `docs/research/research-rules.md` in their order, none empty. **What caused it** names
  `framework.md` or `tools.md`; **Visible to the victim** begins with `yes`, `no` or `only`;
  **Condition and strength** holds `strong`, `medium` or `weak`; **Technique** holds an ATT&CK
  identifier or `none`. A part that says `not known` passes.
- Each table in the numbered sections of `tools.md`, and the consolidated table of `incidents.md`,
  carries the header row of the template's.
- No document says that a source was not reached: `host refused`, `page not read`,
  `not read in full`, `search summary` and wording of that kind.
- No placeholder of the template, text between `{{` and `}}`, is left.

Fenced blocks are exempt from every check, and code spans from the last two. In the template
itself a placeholder stands for a value, so the forms of dates, addresses and the parts of an
entry are checked in the other folders only.

The folders `artex`, `cairn`, `decepticon` and `nemesiis` are older than the template. The lint
reads one of them only when it is named: `scripts/researchlint.sh . artex`.

## 5. Version pins

| Pin | Lives in |
| --- | --- |
| Go | the `go` directive of `go.mod` |
| Dependencies | `go.mod` and `go.sum` |
| golangci-lint and the hooks | the `rev` of each entry in `.pre-commit-config.yaml` |
| GitHub Actions | the commit SHA and version comment on each `uses:` line |
| BalrogsGate | the release tag on each of its `uses:` lines in `ci.yml` and `update.yml` |
| Version ceilings | `upgrade.limits` |

`scripts/tools.sh` reads the golangci-lint version from `.pre-commit-config.yaml` and builds it with
the module's Go version, because the linter refuses a module newer than the Go that built it. It
rebuilds when either version changes.

## 6. CI

`.github/workflows/ci.yml` calls the reusable workflows of
[BalrogsGate](https://github.com/Get-Sybers/BalrogsGate) at one release. It runs on pull requests, on
pushes to `main`, weekly and on demand, with read-only permissions.

| Job | Runs |
| --- | --- |
| `changes` | decides from the changed files whether the job `go` is needed; a change of documentation alone needs none |
| `lint` | the hooks of `.pre-commit-config.yaml`, among them the structural lint, the research lint and the tests of both; gitleaks over the whole history; the share of comments in the code; the files a repository has to have; the title of the pull request |
| `docs` | markdownlint, the links and anchors inside the repository, and the spelling of the documentation |
| `go` | on Linux: the structure of the module, `gofmt`, `go vet`, `go mod tidy -diff`, golangci-lint and govulncheck. On Linux for amd64 and arm64, on Windows and on macOS: the build and the tests, both once more with the tag `integration`, which builds the binary and drives it through `os/exec`, the build for windows/arm64 and darwin/amd64, and `go generate` |
| `verdict` | holds every job to what `changes` asked of it |
| `all_green` | passes on that verdict; the one status check a branch rule requires |

`.github/workflows/update.yml` runs weekly. It moves the revisions in `.pre-commit-config.yaml` to the
newest release that is seven days old, the `go` directive to the newest Go or to its ceiling in
`upgrade.limits`, and govulncheck in the `Makefile` to its newest version, in one pull request. Dependabot raises the Go modules weekly and the GitHub Actions
daily, seven days after a release. It raises BalrogsGate and the modules of Get-Sybers without that
wait, and `lint` fails when a pin of BalrogsGate is behind its latest release.

## 7. Upgrade

`make upgrade` moves the `go` directive and every dependency to the newest version, re-applies each
ceiling in `upgrade.limits`, runs `go mod tidy`, then runs the gate. When the gate fails, `go.mod`
and `go.sum` are restored.

## 8. Release

`.github/workflows/release.yml` is run by hand. It builds the Windows binary from any branch and
keeps it with the run for 14 days; run with `publish`, it publishes that build as a GitHub
release.

- The version is never an input: it is the newest `## [X.Y.Z]` of `CHANGELOG.md`, raised in the pull
  request that cuts the release. A build that is not a publish is `v0.0.0`, which is no release.
- A version with a hyphen after it is a pre-release: `## [0.7.0-alpha]` and `## [0.7.0-alpha.2]`.
  What follows the hyphen is letters and digits, in parts that a dot divides.
- The branch the workflow is run on says what it may publish. `main` publishes a release, `X.Y.Z`,
  and no pre-release. A branch named after a pre-release, `v` and the version, publishes that
  pre-release and any that adds parts to it after a dot: `v0.7.0-alpha` publishes `0.7.0-alpha`
  and `0.7.0-alpha.2`, and neither `0.7.0-beta` nor `0.7.0`. No other branch and no tag publishes.
- A pre-release is published as one, and is never the latest release.
- A release is made once. A publish stops when the tag of the version is there already: when the
  run begins, and again before the release is made.
- The `build` job runs on Windows with a token that reads: the tests, the integration test, then
  `go build -trimpath -buildvcs=true` for windows/amd64. When the binary is built the checkout is
  as it was checked out, and tagged with the version; the tag is the checkout's alone until the
  release is published.
- Go stamps the binary from git, and `go version -m` shows the stamp: the version, the commit and
  `vcs.modified=false`. The job stops when the stamp of the built file says otherwise. A clone of
  the tag, built with the same Go and the same command, gives the same file. Go takes the version
  from the tag while the module is of `v0` or `v1`: from `v2` on, the path of the module ends in
  the major version.
- The job runs the built file against the PowerShell fixture, writes its `.sha256` and the release
  notes, which are the changelog section of the version, and keeps the three with the run.
- The `publish` job is the one job with a token that writes, and runs no code of the repository.
  It runs in the `release` environment, where a required reviewer approves it when the repository
  settings name one. It takes the build of the `build` job, checks it against its checksum, attests
  its provenance, and publishes `slopmop-<version>-windows-amd64.exe` and its `.sha256` as the
  release, which tags the commit with the version. The commit is the one the run was started
  on, the head of `main` or of the branch of the pre-release.
- A pre-release whose version is the name of its branch gives the repository a tag and a branch
  of one name, `v0.7.0-alpha`. GitHub keeps the two apart; `git` asks which is meant where the
  name stands alone, and takes `refs/tags/v0.7.0-alpha` or `refs/heads/v0.7.0-alpha` in full.
- `gh attestation verify slopmop-<version>-windows-amd64.exe -R Get-Sybers/slopMop` shows that the
  workflow built a downloaded file.

A pull request that changes the workflow runs the `build` job.
