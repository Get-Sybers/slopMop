# Broken indicators

What a victim of Broken sees. Read from `example/broken` at `abc1234`.

## 1. What the victim sees

### 1.1 In the web-server log

#### An entry with no table

One GET to each new asset.

#### An entry with faulty parts

| Part | Holds |
| --- | --- |
| **What the victim sees** | One `GET` in the access log. |
| **Why** | The title of the page feeds the planner. |
| **What caused it** | A probe. |
| **Visible to the victim** | sometimes |
| **Condition and strength** | Whenever an asset is new. |
| **Technique** | Scanning. |
| **Seen by** | An analyst. |
| **In the framework's own folder** | |

#### An entry with one part

| Part | Holds |
| --- | --- |
| **What the victim sees** | One `GET` in the access log. |

## 2. What cannot be traced back

No report prints an observable that the source does not explain.

## Not confirmed

No claim of this document stands as not confirmed.

## Sources

| # | Source | Taken from it |
| --- | --- | --- |
| 1 | Acme Labs, "Inside Broken" | "Detection" |
