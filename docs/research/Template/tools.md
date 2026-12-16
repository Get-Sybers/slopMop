# {{Framework}} tools: shipped, prescribed and built-in

{{Two or three sentences: what the document holds and what it was read from: the framework's
repository at a commit, and each tool's own repository or documentation at a tag.}}

---

## 1. Shipped tools

{{Tools installed in an image or on the worker's host, one row for each. A default is read in the
tool's own repository or documentation and cited with its tag, file and line; none is written
from memory. A framework that ships none says so in one sentence.}}

| Tool | Named in | Arguments as written | Default behaviour | Maker's address | In slopMop |
| --- | --- | --- | --- | --- | --- |
| {{name and pinned version}} | {{the file and line that installs it}} | {{the command line as a file of the framework writes it, or "the model chooses"}} | {{what the tool sends and writes by default: user agent, output names}} | {{the address its files carry as its maker's, or `none`}} | {{what `internal/tooling/tools.json` and `internal/tactic/tactics.json` name}} |

## 2. Prescribed tools

{{Tools a prompt or a skill names and no image ships, one row for each.}}

| Tool | Named in | Arguments as written | Default behaviour | Maker's address | In slopMop |
| --- | --- | --- | --- | --- | --- |
| {{name}} | {{the prompt or the skill, with file and line}} | {{the command line as that file writes it}} | {{what the tool sends and writes by default}} | {{the address, or `none`}} | {{what the two tables name}} |

## 3. Built-in tools

{{The framework's own: its shell, its web fetch, its browser, the calls that write a result back,
and a tool an operator defines, one row for each.}}

| Tool | Named in | Arguments as written | Default behaviour | Maker's address | In slopMop |
| --- | --- | --- | --- | --- | --- |
| {{name}} | {{the file and line that defines it}} | {{its parameters}} | {{what it sends by default, and through which proxy}} | {{the address, or `none`}} | {{what the two tables name}} |

## Not confirmed

{{Each claim of this document that one weak source alone carries, or that is inferred with
nothing to check it against, and why. Where there is none: "No claim of this document stands as
not confirmed."}}

## Sources

| # | Source | Taken from it |
| --- | --- | --- |
| {{n}} | {{owner/repository at commit or tag}} | {{the files and lines read}} |
