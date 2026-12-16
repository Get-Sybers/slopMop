# {{Framework}} framework: goals, intents, constraints, networking and quirks

{{Two or three sentences: what the document holds and what it was read from. Each repository is
named with its address and the commit read; nothing of it is built, run or imported.}}

---

## 1. Goals, intents and the planning loop

{{The machine from the attacker's side: how an operator's goal becomes units of work, who carries
a unit out and with what, and how a result returns. One `###` part for each stage the framework
has, such as the decomposition of a goal, the constraints, the planner, the worker and the proof
a finding needs. Each statement carries its standing and its place in the source: file and line,
and the checkout where checkouts differ. For a campaign built on one flaw, the unit of work is
the request that triggers the flaw and what runs after it.}}

### 1.1 {{A stage of the loop}}

{{What it is given, what it does and what it hands on, with file and line.}}

### 1.2 Identifiers that carry from the plan into what a worker writes

{{Each identifier that reaches a prompt, a path or a session name, and so can stand in a value on
a victim.}}

| Identifier | Form | Made in | Passed to the worker in |
| --- | --- | --- | --- |
| {{name}} | {{its form, such as `i<N>`}} | {{`file:line`}} | {{`file:line`}} |

### 1.3 The chain from a goal to a target

{{Every link from the operator's goal to a request on a target and back, in order.}}

| Link | Source | Leaves something the victim sees |
| --- | --- | --- |
| {{1. Operator's goal}} | {{`file:line`}} | {{yes, no, or how it shapes what is seen}} |

## 2. How workers network to targets

{{What stands between a worker and a target, and what of it a target sees: the sandbox and its
egress, a proxy that records or re-originates traffic, pacing, a probe the engine itself sends,
callbacks and tunnels. One `###` part for each. For each way in, such as an API, an injection, a
script in a browser or a cloud control plane, the part says over what it runs and which encoding
or log format carries the evidence, so that it is known what is read and decoded to see it.}}

### 2.1 {{A part of the path to a target}}

{{What it does to a request, with file and line, and whether a target sees it.}}

### 2.2 User agents visible on a target

| User agent | Source | Checkouts | On-target visibility |
| --- | --- | --- | --- |
| {{`name/1.0`}} | {{`file:line`, or the tool's own default}} | {{which carry it}} | {{the log that shows it, and under which setting}} |

## 3. What the prompts and skills teach

{{What a planner and a worker are told to achieve and how: the technique each prompt and skill
teaches, named by its class, and the tools it prescribes. A tool's own facts stand in `tools.md`.
No working exploit and no assembled payload is written.}}

| Prompt or skill | Checkouts | Teaches | Prescribes | Source |
| --- | --- | --- | --- | --- |
| {{`skill-name`}} | {{which carry it}} | {{the technique, by class}} | {{the tools, as `tools.md` names them}} | {{`skills/skill-name/SKILL.md:line`}} |

## 4. Quirks that identify the framework on the host that runs it

{{What stands on the operator's own machine. It says which framework produced a folder; it is no
technique used against a victim and is never written as one. Strongest first.}}

| Marker | Where | Checkouts | Fixed in | Strength |
| --- | --- | --- | --- | --- |
| {{`tasks/<task>/i<N>/`}} | {{`file:line`}} | {{which carry it}} | {{code, a prompt, or the model's choice}} | {{strong, medium or weak, with the reason}} |

## 5. Differences between checkouts

{{One column for each checkout read and one row for each feature an entry of `indicators.md`
depends on. A framework read at one commit says so in one sentence and names its forks and
renames.}}

| Feature | {{owner/repository at commit}} | {{owner/repository at commit}} |
| --- | --- | --- |
| {{feature}} | {{present, absent, or the value}} | {{present, absent, or the value}} |

## 6. What slopMop reads now and what it holds nothing for

{{One item for each table or file of this repository, named by its path and checked in it: what
it reads of the framework's own records, such as a run folder, a transcript or a structured
format, and what it holds nothing for.}}

- {{`internal/intent/paths.json` reads the run folder; it does not read the session key.}}

## Not confirmed

{{Each claim of this document that one weak source alone carries, or that is inferred with
nothing to check it against, and why. Where there is none: "No claim of this document stands as
not confirmed."}}

## Sources

| # | Source | Taken from it |
| --- | --- | --- |
| {{n}} | {{owner/repository at commit}} | {{the files and lines read}} |
