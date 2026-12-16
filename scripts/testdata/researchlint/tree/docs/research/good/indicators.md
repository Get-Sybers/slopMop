# Good indicators

What a victim of Good sees, tied back to its cause. Read from `example/good` at `abc1234`.

## 1. What the victim sees

### 1.1 In the web-server log

#### One GET with the user agent of the framework

| Part | Holds |
| --- | --- |
| **What the victim sees** | One `GET` with `User-Agent: good/1.0` in the access log. |
| **What caused it** | The probe of `probe.go:7` at `abc1234`; `framework.md`, section 2. |
| **Why** | The title of the page feeds the planner. |
| **Visible to the victim** | yes |
| **Condition and strength** | Whenever an asset is new. Strong: the string is fixed in code. |
| **Technique** | `T1594` Search Victim-Owned Websites, Reconnaissance. |
| **In the framework's own folder** | The exchange in the index of the recording proxy. |

#### What the planner reads of an old response

| Part | Holds |
| --- | --- |
| **What the victim sees** | Nothing. |
| **What caused it** | not known |
| **Why** | not known |
| **Visible to the victim** | no |
| **Condition and strength** | not known |
| **Technique** | none: it runs on the operator's own host. |
| **In the framework's own folder** | The call in a transcript. |

## 2. What cannot be traced back

No report prints an observable that the source does not explain.

## Not confirmed

No claim of this document stands as not confirmed.

## Sources

| # | Source | Taken from it |
| --- | --- | --- |
| 1 | Acme Labs, "Inside Good" | "Detection" |
| 2 | `example/good` at `abc1234` | `probe.go:7` |
