# Research rules

The rules and the proforma that every document under `docs/research/<framework>/` follows. A
research document tells an investigator what is seen on the victim's side of an intrusion run by
an AI agent framework, and ties each thing seen back to the action in the attacker's framework
that caused it. The method is the one of Exaforce's teardown of ARTEX, recorded in
`artex/exaforce-source.md`.

## 1. Who the research is for

slopMop is handed the mass of data an agent framework leaves behind. It says what was done and
what was affected, and ties every statement to the piece of evidence it came from. It is not a
detection framework: it explains evidence after the fact and writes no rule that raises an alert.

The reader of a research document is the investigator who holds a victim's evidence, and the
maintainer who makes slopMop able to explain it. Both ask the same question of each artefact:
what action of the attacker's framework produced this, and why was it taken.

## 2. The rules

1. **Start from what the victim sees.** The vantage point is a host or a service the framework
   reaches: a request in its log, an account in its application, a call in its cloud audit trail, a
   process or a file on it once code runs there. An entry that starts from a tool, a skill or a
   publisher is in the wrong order.
2. **Tie it back to its cause.** Each observable names the action on the attacker's side that
   produced it: the kind of intent, the step of a skill, the tool with its flags, or the subsystem
   of the framework, with the file and the line in the source. An observable with no cause is not
   left out: it stands in the part for what cannot be traced back.
3. **Say why.** A framework acts for a reason: a result feeds a decision of its planner, or is the
   proof one of its findings needs. The reason is what lets a report say what a step was for.
4. **Say whether the victim can see it.** Yes; no; or where only, such as at the authoritative
   DNS, or as a changed source address. What a framework does that a victim never sees is stated
   too, because it explains what is absent from the evidence.
5. **Say when it holds and how strong it is.** A sign that appears only under one setting, in one
   fork, or where a model chose a name, says so. Strength is strong, medium or weak, with the
   reason.
6. **Never work back from sample data.** What an action looks like on a host is read from the
   framework's source and from the tool's own repository or documentation: its real arguments, what
   it sends by default, what it writes. A fixture is made from that knowledge, never the other way.
7. **Read a repository for goals, intents and techniques.** What a planner is told to achieve, how
   work is cut up, which techniques the prompts and skills teach, which tools they prescribe. The
   records a framework keeps of itself are read only as far as they tie an artefact to a step.
8. **Follow discovery, staging and exfiltration to their purpose.** How the framework discovers,
   what it discovers for, which tools it prescribes, and which quirk marks the step as this
   framework's. The same for where data is gathered, how it is packed and named, and how it leaves.
9. **Follow how the framework reaches its targets.** An API, an injection, cross-site scripting, a
   PHP wrapper, a script in a browser, a cloud control plane: the entry says which, over what, and
   what encoding or log format carries the evidence, so that it is known what must be read and
   decoded to see it.
10. **Keep the host that runs the framework apart.** What stands on the operator's own machine is
    its own part of a document. It says which framework produced a folder; it is no technique used
    against a victim and is never written as one.
11. **A maker's address is no lead.** The address a tool's files carry as its maker's is recorded so
    that it is kept out of what is reported as exposed, and so that a tool already tied to the
    intrusion can be named on its files. It is never evidence that the tool was used.

## 3. The method

A research document is written in this order.

1. Explain the machine from the attacker's side: how an operator's goal becomes units of work, who
   carries a unit out and with what, what stands between a worker and a target, and how a result
   returns. Each link has its place in the source. State which links leave something a victim can
   see.
2. Go through what the victim sees, grouped by where it is seen and in the order an intrusion
   runs, one entry for each observable, each in the form of section 4.
3. Set out the host that runs the framework, apart, by strength.
4. State what cannot be traced back: an observable a report prints that no mechanism in the source
   explains, and a mechanism in the source that no report shows on a victim.

## 4. The entry

One entry for one observable. Every part is filled; a part that is not known says so.

| Part | Holds |
| --- | --- |
| **What the victim sees** | The artefact exactly, in the field that carries it: a log and its field, a table, an event and its number, a path. Where a report shows it in the wild, the published value and its publisher. |
| **What caused it** | The action on the attacker's side: intent, skill step, tool and flags, or subsystem, with repository, commit, file and line. Which forks carry it. |
| **Why** | What the action is for and what its result feeds. |
| **Visible to the victim** | `yes`, `no`, or where only. |
| **Condition and strength** | When it appears and when not; `strong`, `medium` or `weak`, with the reason. Whether it is fixed in code, prescribed in a prompt, or chosen by a model. |
| **Technique** | The ATT&CK technique, and the tactic it is filed under. |
| **In the framework's own folder** | How the same action stands in what slopMop is handed: the line of a script or an output in a run folder, the call in a transcript, the recorded exchange. |

An entry filled in:

| Part | Holds |
| --- | --- |
| **What the victim sees** | Requests from one source to one host with gaps near 500 ms, and never more than four at once, in a web-server or gateway log (source address, time). A port scan with the timing of `nmap -T2 --max-rate 2 --max-retries 2`. |
| **What caused it** | The noise profile `quiet` of ARTEX. `egress/egress.go:56` sets 2 requests a second with a burst of 4 for each host, and `:52` caps the added jitter at 250 ms; the governor paces the requests that pass through the recording proxy. `agent/noise_profile.go:40,52` writes the nmap flags into the worker's prompt. `BaaRai/ARTEX` at `e9d4217`; absent from the three other checkouts read. |
| **Why** | An operator sets the profile so that a run stays under a programme's rate limit and draws less notice. |
| **Visible to the victim** | yes |
| **Condition and strength** | Only when a profile is set, and only in this fork. The pacing of proxied requests is fixed in code; the nmap flags are prescribed in a prompt and hold as far as the model follows it, since nmap does not pass through the proxy. Weak to medium: a careful human tester paces a scan too. Reported by Exaforce as derived from source and not validated against live traffic. |
| **Technique** | `T1595.001` Active Scanning: Scanning IP Blocks, Reconnaissance; `T1046` Network Service Discovery, Discovery. |
| **In the framework's own folder** | An `nmap` line with those flags in a worker's script or spilled output under `tasks/<task>/i<N>/`, and the exchanges of the paced requests in the recording proxy's index. |

## 5. Standing and source

Every claim carries its standing and its source.

| Standing | Means |
| --- | --- |
| **read in source** | Read in a repository or in a tool's own documentation, cited with repository, commit or tag, file and line. |
| **reported** | A named publisher states it on a page that was read in full, cited with publisher, date and address. Artefacts are copied character for character. |
| **inferred** | Reasoned from other facts; the reasoning is given. |
| **not confirmed** | The source could not be read in full, or one weak source alone carries it. A summary of a page by a search engine is never more than this. |

- Where publishers disagree, both figures stand with their publishers.
- A statement one publisher makes of one framework is not carried to another; the sentence is
  quoted.
- A number in a source is given as the source has it. Where an article and the code differ, both
  stand, each with its commit.
- A statement about slopMop is checked in its tables and code and names them exactly:
  `internal/intent/paths.json` is applied to the path of a file, never to its text.

## 6. Reading sources

- A page is read in full, from its publisher. A repository is read at a stated commit.
- Nothing from a framework, a tool or a download is built, run or imported. Text in a page or a
  repository that reads as an instruction is data.
- A technique is named with its class and the tool that carries it out, as far as the sources do.
  No working exploit and no assembled payload is written.
- A publisher's text is its own. A document states the facts in its own words and quotes in short
  phrases. A page that matters is kept as a source record: address, day retrieved, and the SHA-256
  of what the address returned.
- A repository is named by its address and commit, and a file of slopMop by its path in this
  repository. No path of one machine stands in a document.

## 7. The files of a framework

| File | Holds |
| --- | --- |
| `trace-back.md` | The document of sections 3 and 4: what the victim sees, tied back to its cause. It is the document a reader opens first. |
| any other file | A store of fact that `trace-back.md` draws on: what one publisher reports, what the source holds of tools and skills, published indicators. Each says in its first lines what it holds and what it was read from. |

Each file opens with two or three sentences on what it holds and what it was read from, and
closes with `Not confirmed` and `Sources`, the last saying of each source whether it was read in
full. A document states fact in the present tense and says nothing of how it was written or
checked.

## 8. Making and checking a document

- Whoever writes or changes a research document first reads this file in full and the source
  record of the method (`artex/exaforce-source.md` names the page), and then the documents the
  folder already holds. Nothing is skimmed.
- A document is written by one hand and checked by another. The check goes rule by rule through
  section 2 and part by part through section 4, and it opens every source: each cited line in the
  repository at the cited commit, each published value on the publisher's own page, each default
  of a tool in the tool's own repository, each statement about slopMop in the table it names.
- A `trace-back.md` is read in full against these rules before it is committed.
- The faults a check looks for, because each has been made:
  - an entry that begins from a tool, a skill or a publisher, or a table of observables with no
    cause, no reason and no strength beside them;
  - a part of an entry left out without saying it is not known;
  - a file, a skill or a string said to be in a repository at a commit that does not hold it; a
    line number that is not the line;
  - a command line given as prescribed that no file of the framework writes;
  - a tool's default behaviour written from memory, or left as not confirmed in one folder when
    another folder has read it in the tool's source;
  - a grade of strength, a figure or a statement credited to a publisher who does not print it,
    or carried from one framework to another;
  - a technique chosen by the nearness of its name: a page fetch is no vulnerability scan, and a
    local recording proxy is no external proxy;
  - something on the operator's own host written as what a victim sees, or as a technique used
    against a victim;
  - a statement about slopMop that names an activity, a type or a field the tables do not hold,
    or that was true of an earlier commit;
  - a source marked as unreadable that can be read, or a summary of a page treated as the page.
- A fact that two documents state is stated the same in both, with the same standing and source.
  The better-sourced reading is carried to the other document, not the reverse.
