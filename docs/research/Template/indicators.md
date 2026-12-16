# {{Framework}} indicators: what the victim sees, tied back to its cause

{{Two or three sentences: what the document holds and what it was read from. It is the document
a reader opens first; `framework.md` holds the machine that each cause below is a part of.}}

---

## 1. What the victim sees

{{Grouped by where it is seen and in the order an intrusion runs: one `###` part for each place,
such as an authoritative DNS, a web-server log, an application's own records, a cloud audit trail
or a host once code runs there, and under it one `####` entry for each observable. Every part of
an entry is filled; a part that is not known says "not known". What the framework does that a
victim never sees is an entry too, with `no` in its fourth part, because it explains what is
absent from the evidence.}}

### 1.1 {{Where it is seen}}

#### {{The observable}}

| Part | Holds |
| --- | --- |
| **What the victim sees** | {{The artefact exactly, in the field that carries it: a log and its field, a table, an event and its number, a path. Where a report shows it in the wild, the published value and its publisher.}} |
| **What caused it** | {{The action on the attacker's side: intent, skill step, tool and flags, or subsystem, with repository, commit, file and line, and the section of `framework.md` or the table of `tools.md` that holds it. Which checkouts carry it.}} |
| **Why** | {{What the action is for and what its result feeds.}} |
| **Visible to the victim** | {{`yes`, `no`, or `only` and where.}} |
| **Condition and strength** | {{When it appears and when not; `strong`, `medium` or `weak`, with the reason. Whether it is fixed in code, prescribed in a prompt, or chosen by a model.}} |
| **Technique** | {{The ATT&CK technique and the tactic it is filed under, or `none` with the reason.}} |
| **In the framework's own folder** | {{How the same action stands in what slopMop is handed: the line of a script or an output in a run folder, the call in a transcript, the recorded exchange.}} |

## 2. What cannot be traced back

### 2.1 Observables the reports print that no mechanism in the source explains

{{Each with its publisher and the incident of `incidents.md` that holds it. Where there is none,
one sentence says so.}}

### 2.2 Mechanisms in the source that no report shows on a victim

{{Each with its file and line and the section of `framework.md` that holds it. Where there is
none, one sentence says so.}}

## Not confirmed

{{Each claim of this document that one weak source alone carries, or that is inferred with
nothing to check it against, and why. Where there is none: "No claim of this document stands as
not confirmed."}}

## Sources

| # | Source | Taken from it |
| --- | --- | --- |
| {{n}} | {{publisher and title, or owner/repository at commit}} | {{the sections of the page, or the files and lines}} |
