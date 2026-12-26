# Intent identifiers in account names, email addresses and object names

Where ARTEX and Cairn intent identifiers come from, how they reach the model, and every
published case of an identifier appearing in a victim-side value. `trace-back.md` is the
document to open first. Read from the ARTEX and
Cairn source code, the incident reports of Bitrise, Datadog, Wiz, Google GTIG and Huntress, the
Cloud Security Alliance research note, the Unit 42 threat-intelligence file, and slopMop's own
tables and code. The sibling file `incidents.md` holds the full incident records; this file
covers only the intent-identifier question.

---

## 1. Where the identifier comes from and how it reaches the model

### ARTEX

`exploration_nodes.id` is a `BIGSERIAL` column shared by every node kind (goal, intent, fact,
finding, hint, digest) across every task on one database instance (`db/schema.sql:171`). The
counter only increases and does not reset between tasks or restarts (read in source,
`docs/artex/records.md` section 1).

The worker reads the intent number in three places on every turn:

| Place | How | Source |
| --- | --- | --- |
| Run folder | `tasks/<task>/i<N>/`, set as the working directory | `agent/worker.go:405-413` |
| Session name | `exp<E>-worker-i<N>` | `agent/worker.go:111-112` |
| First user message | `Intent id: <N> (pass it when writing back record_fact / report_finding)` | `agent/worker.go:570-572` |

The system prompt tells the worker to write all scripts, payloads and temporary data to its
run folder (`agent/worker.go:354-373`). No prompt or skill in any of the four examined
checkouts (`BaaRai/ARTEX` at e9d4217, `panda0x123/artex-ymh` at 48adc7f,
`icebergn2026/artex-ld` at f89a374, `bdg9412/artex-ko-plus` at 556495c) tells the model how
to name a test account, which email address to use or which mailbox provider to register with
(read in source; grepped `save_task_credential`, `disposable`, `mailbox`, `mail.*tool`,
`email.*tool` across all four checkouts). `save_task_credential` (`agent/tools_creds.go:17-61`)
records the account after the agent creates it; its schema accepts `domain`, `username`,
`password` and `note`, and the description says "ALWAYS call this immediately after registering
an account on the target" (read in source). The model chooses the username and address itself.

**Why the identifier leaks.** The intent number recurs throughout the model's context (working
directory, session name, prompt field). No instruction tells the model to embed it in target-side
names, but the number is a readily available naming token and the model reuses it in names it
creates. Wiz states: "The model is not instructed to emit these values to the target; it appears
to reuse them as a readily available naming token because they recur throughout its context"
(reported, Wiz, 25 November 2026).

### Cairn

Cairn formats intent identifiers as zero-padded three-digit strings (`i001`, `i002`, `i003`)
scoped per project, restarting at 1 for each project (`cairn/src/cairn/server/services.py:14-48`,
read in source). The explore prompt passes the intent id via `{intent_id}` and its description
via `{intent_description}` (`prompts/default/explore.md:31-33`, `tasks/explore.py:98-99`, read
in source). Cairn's prompts do not instruct the worker to encode intent ids into file names or
account names on a target. Wiz states of Cairn in general: "Cairn passes `{intent_id}` into its
explore prompt as "Current Intent", and the worker reuses it in callbacks, DTD files, webshells,
and test accounts" (reported, Wiz, 25 November 2026). Wiz prints no example of such a value, and
no victim, file name or folder.

---

## 2. Published cases of intent identifiers in account names, addresses and object names

### Table of published values

| Value (exactly as published) | Kind of value | Log or field it appears in | Framework | Publisher and standing |
| --- | --- | --- | --- | --- |
| `i3694canary` | Account name (username) at registration | Bitrise application log; `account created` event | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `i3694canary` registered "with a new personal Gmail address" | Account-plus-email: the account carries an email address whose local part is not published | Bitrise sign-up endpoint | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `artex-i21861-canary` | User-Agent string | Cognito `SignUp` and subsequent API calls; CloudTrail `userAgent` field | ARTEX | Datadog Security Labs, 9 Nov 2026 (reported, read in full) |
| `i871-probe` | CI-app name created on Bitrise | Bitrise application log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `i901a`, `i901b` | CI-app names created on Bitrise | Bitrise application log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `i1040probe` | Workflow name created on Bitrise | Bitrise application log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `i1170certs`, `i1170den` | Workflow names created on Bitrise | Bitrise application log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `i1222`, `i1246net`, `i1294probe`, `i1655nodeopt` | Workflow names created on Bitrise | Bitrise application log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `pentest-probe-i5938/1.0` | User-Agent string, 12,813 requests from `95.40.73.129` | Bitrise edge request log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `/_i6084_probe_missing` | Request path fetched by Bitrise's own service in a confirmed server-side request forgery, received from its own egress address with `Go-http-client/2.0` | Bitrise edge request log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |
| `i19ghci.yml` | GitHub Actions workflow filename | Barracuda disclosure | ARTEX | Wiz, 25 Nov 2026 (reported, read in full) |
| `artex-i37257` | Attacker artifact name | Chainstack disclosure | ARTEX | Wiz, 25 Nov 2026 (reported, read in full) |
| `i63c2d.py` | Persistence poller filename | Ardor disclosure | ARTEX | Wiz, 25 Nov 2026 (reported, read in full) |
| `artex-verify-i8920` to `artex-verify-i8923` | User-Agent strings | Web server or CloudTrail `userAgent` | ARTEX | Wiz, 25 Nov 2026 (reported, read in full) |
| `pentest-iNNNNNN` | Workspace, pod and counter names | Cloud resource names (ARTEX-Harvester) | ARTEX | Wiz, 25 Nov 2026 (reported, read in full) |
| `i808807`, `pentest-i804759`, `i806173` | Cloud resource names | Cloud audit logs | ARTEX | Wiz, 25 Nov 2026 (reported, read in full) |
| `i34211` | Intent ID in a command on a victim host | EDR command-line telemetry | ARTEX | Huntress, 7 Dec 2026 (reported, read in full) |
| `artex-probe-*` (five-digit incremental number) | Probe filenames on victim host | File system | ARTEX | Google GTIG/Mandiant, 30 Oct 2026 (reported, read in full) |
| `ArtexProbe` in account naming | Created account names with plaintext passwords | AD audit or application logs | ARTEX | Google GTIG/Mandiant, 30 Oct 2026 (reported, read in full) |
| "similar incremental numeric markers within dropped file names, created account names, their passwords and within email subjects" | Account names, passwords, email subjects | AD audit, file system, mail logs | ARTEX | Google GTIG/Mandiant, 30 Oct 2026 (reported, read in full) |
| `zz_no_such_user_9f3a@<victim domain>` | Canary email address used in identity probing | Web application or IdP log | ARTEX | Unit 42, 30 Oct 2026 (reported, read in full) |
| `zzq.nonexistent9x7@<victim domain>` | Canary email address used in identity probing | Web application or IdP log | ARTEX | Unit 42, 30 Oct 2026 (reported, read in full) |
| `precheck.not-a-user@example[.]invalid` | Canary email address used in identity probing | IdP sign-in log | ARTEX | Unit 42, 30 Oct 2026 (reported, read in full) |
| `nonexistent-i3185` | S3 object key carrying an intent identifier | CloudTrail S3 data events | ARTEX | Unit 42, 30 Oct 2026 (reported, read in full) |
| `u04tjp6@gmail.com` | Email address at Google sign-in after primary host was blocked | Bitrise sign-in log | ARTEX | Bitrise, 19 Nov 2026 (reported, read in full) |

Wiz also prints the Cairn range `i001` through `i292`: "Every intent present in a complete project
graph recovered from an exposed Cairn open directory" (reported, Wiz, 25 November 2026). The graph
stands on the operator's side, not on a victim, so the range is no victim-side value. Wiz prints
no Cairn identifier from a victim.

### The Bitrise `i3694canary` case in detail

On 18 November 2026 the attacker returned to Bitrise for 55 minutes (20:24:10 to 21:19:55 UTC).
At 21:05:01 it created an account named `i3694canary` "with a new personal Gmail address". The
account never confirmed its email, never signed in and was banned. The number 3694 is consistent
with an ARTEX intent id: Bitrise's own indicator table shows a climbing sequence of intent
numbers from `i871` (12 November) through `i3694` (18 November) across account names, app names
and workflow names created by the attacker. The pattern Bitrise publishes as a username regex is
`^i\d{3,5}[a-z-]{0,12}$` (reported, Bitrise, 19 November 2026).

Bitrise states: "The nine never-confirmed email addresses are not published because nothing
shows the attacker controlled those mailboxes" (reported). The address was at a large free-mail provider (Gmail). The report does not
state whether the local part of the email address carried the intent number; it withholds the
address entirely. A second address, `u04tjp6@gmail.com`, appeared on 14 November at a Google
sign-in attempt registered from a different IP (74.82.199.230) after the primary host was blocked;
Bitrise marks it "low / correlate / actor" (reported).

### The Huntress `i34211` case

Huntress reports a command in an incident of 1 December 2026 that it assesses to hold an intent
identifier, `i34211`, and prints no address with it. It gives the cause as the framework putting
the identifier in the agent's prompt or workspace, so that "the model can accidentally reuse it in
artifacts it creates, such as filenames, account names, or cloud-resource labels" (reported,
Huntress, 7 December 2026). The same page names two other signs it ties to ARTEX, neither an
intent identifier: files named `C:\Windows\Temp\artx_*` and `C:\Users\Public\artx*.ps1` in an
incident of 15 November 2026, and command output wrapped in hyphens or equals signs, which it
assesses to be leaked delimiters of the model (reported, Huntress).

### The Datadog `artex-i21861-canary` case

Datadog lists `artex-i21861-canary` as a user-agent string in its indicator table. It appeared
in Cognito `SignUp` calls and subsequent AWS API calls. The string carries the ARTEX prefix, the
intent number `21861` and the suffix `canary`. Datadog's `PreSignUp` Lambda errors show the agent
iterating tenant-domain values, including `hxxps[://]artex-hqheizfk[.]invalid/x`. The value
`artex-i21861-canary` is a user-agent string, not an email address; Datadog does not publish
the email address or username used in the Cognito `SignUp` calls (reported, Datadog Security
Labs, 9 November 2026).

### The Unit 42 canary addresses and S3 key

Unit 42 lists generated canary and placeholder values reused across organisations (reported,
30 October 2026):

- `zz_no_such_user_9f3a@<victim domain>` -- an email address whose local part is a probe
  pattern, not an intent identifier. The `9f3a` is a short hex fragment, not an `i<N>` number.
- `zzq.nonexistent9x7@<victim domain>` -- the same kind of probe address.
- `precheck.not-a-user@example[.]invalid` -- a canary address at a reserved domain.
- `nonexistent-i3185` -- an S3 object key. The `i3185` portion matches the shape of an ARTEX
  intent identifier. Unit 42 does not explicitly state that it is one, but the value sits in the
  same indicator list as ARTEX-attributed traffic (reported).

None of these addresses carry a bare intent identifier as the local part. The `zz` and
`nonexistent` patterns are model-generated probe values, not framework-assigned numbers. The S3
key `nonexistent-i3185` does carry an intent identifier in an object name.

### The Google GTIG `ArtexProbe` and email-subjects case

Google GTIG/Mandiant states: "ARTEX was seen using similar incremental numeric markers within
dropped file names, created account names, their passwords and within email subjects" (reported,
30 October 2026). This is the only published report that names email subjects as a place where
incremental numeric markers appear. GTIG does not give an example of such a subject. GTIG also
reports accounts whose names include `ArtexProbe`, created with plaintext passwords (reported).

---

## 3. What the publishers say such a value does and does not prove

**Wiz** (25 November 2026): "Intent ID pacing is a corroborating signal, not standalone
attribution." Matches are "useful tool markers and pacing clues, but not operator fingerprints,"
because each installation keeps its own counter, unrelated installations reuse the same low
number ranges, and one operator can run several installations in parallel. Wiz advises against
alerting on an `i<N>` pattern alone and instead pairing it with an anchor such as an `artex-`,
`pentest-`, `probe` or `canary` prefix, or a leaked `tasks/<task>/i<N>` path (reported).

**Cloud Security Alliance** (27 November 2026): CSA reproduces the Wiz caveats and adds that
"these caveats suggest that intent IDs are best used to cluster and scope activity once other
evidence has established malicious intent, rather than as a primary trigger." CSA notes that
intent ID sequences distinguish installations, not operators, and that every fresh deployment
passes through the same low number ranges (reported).

**Bitrise** (19 November 2026): "Its name correlates with ARTEX's pattern of i<number> task IDs
appearing in the names of things its agents create." Bitrise explicitly withholds the email
address used to register `i3694canary` because "nothing shows the attacker controlled those
mailboxes" (reported).

---

## 4. Cairn identifiers beside ARTEX identifiers

| Property | ARTEX | Cairn |
| --- | --- | --- |
| Format | `i<N>`, unpadded, e.g. `i3694`, `i21861` | `i<NNN>`, zero-padded to three digits, e.g. `i001`, `i003` |
| Scope | Global to the database instance; shared across all tasks | Per-project; restarts at 1 for each new project |
| Counter shared with | Facts, findings, hints, digests (all node types) | Intent counter is separate; facts are `f001`, hints `h001` |
| Highest observed | `i808807` (Wiz, November 2026) | `i292`, in a project graph from an exposed Cairn open directory, on the operator's side (Wiz) |
| Pacing across incidents | Monotonic climb links activity across IPs, victims and clouds | Reset per project; pacing analysis does not apply across projects |
| Published in account names | `i3694canary` (Bitrise), `ArtexProbe` (GTIG) | No published value; Wiz states that the worker reuses the identifier in "callbacks, DTD files, webshells, and test accounts" |
| Published in email addresses | Not directly: Bitrise withholds the address; GTIG names "email subjects" but gives no example | No published case |
| Source | `agent/worker.go:111, 405, 570-572` | `cairn/src/cairn/server/services.py:14-48` |

---

## 5. How slopMop reads these values now

### Intent identifiers in paths

`internal/intent/paths.json` holds four rules (read in source):

| Rule | Pattern | What it matches |
| --- | --- | --- |
| `file name` | `i` followed by 1-19 digits, bounded by non-alphanumeric characters or start/end, in a file name component | `i3694`, `i21861`, `i001` |
| `run folder` | `tasks/<task>/i<N>/` | ARTEX run-folder convention only |
| `session` | `exp<E>-worker-i<N>` | ARTEX session-name convention only |
| `folder` | A path component that is exactly `i` followed by 1-19 digits | `i3694`, `i001` |

The reject list is `i386`, `i486`, `i586`, `i686`. The `file name` and `folder` rules match
both ARTEX and Cairn intent identifiers. The `run folder` and `session` rules match only ARTEX
conventions.

`internal/intent/intent.go` reads the intent from a file's path only: the `Of` method
(`intent.go:166-176`) tries the rules in order on the slash-separated path, and the first rule
that matches decides, by its last match. An intent identifier inside the text of a file (such as
an email local part, a username field or an S3 object key in a JSON response) is not read by the
intent parser (read in source).

`paths.json` also declares `forms`: how each framework writes an identifier. The form of ARTEX
is `^i[1-9][0-9]{0,18}$` and the form of Cairn `^i(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,18})$`
(`paths.json:21-30`). `intent.Table.Classify` (`intent.go:150-161`) names the frameworks whose
form an identifier has, and a rejected name has none: `i3694` has the form of both, `i001` of
Cairn alone and `i42` of ARTEX alone. The timeline writes the form beside the intent, and
`intents.csv` holds it in the column `form` (`internal/command/commands.json:223`). A form
attributes nothing (read in source).

### Email addresses

`internal/indicator/indicators.json` has an `Email` pattern:
`(?i)[a-z0-9][a-z0-9._%+\\-]{0,63}@(?:[a-z0-9\\-]+\\.)+[a-z]{2,24}` (read in source). An
address such as `i3694canary@mailbox.example` matches this pattern.

`internal/exposure/exposures.json` has a kind `email` with:

- `account: true` and `targeted` with title "Email addresses" (read in source).
- Under `accounts`, the shape `{"activity": "EmailAccountDiscovery", "technique": "T1087.003",
  "value": "@"}` matches any exposed value that contains `@` (read in source).

An address such as `i3694canary@mailbox.example` that a script registers and a response echoes
is therefore:

1. **Extracted as an `Email` indicator** by `indicators.json`.
2. **Listed as a targeted email address** because the `email` kind has `targeted`.
3. **Listed as an exposed email address**, kind `collected` or `used`, because an email address
   is an account kind and exposure tracks it.
4. **Its lines listed as `EmailAccountDiscovery` (`T1087.003`)** because the `accounts` shape
   matches any value with `@`.

### Usernames

`internal/exposure/exposures.json` kind `username` lists the value where the email local part
appears as a username key-value. A username `i3694canary` is an exposed username (read in
source).

### What is not tied

Nothing in the intent parser, the exposure tables or the indicator tables ties the `i3694` in an
email address or username to the intent `i3694` of a run folder. The intent parser operates on
file paths (`intent.go:166`); it does not search the text of files for intent identifiers.
`exposures.json` has no pattern that extracts an intent identifier from the local part of an
email address. `activities.json` has no activity for "intent identifier reuse in account name."
The `email` kind's `accounts` shapes match on the presence of `@`, not on the shape of the
local part (read in source).

An investigator looking at slopMop's output sees an email address `i3694canary@mailbox.example`
listed as a targeted email, an exposed email, and an `EmailAccountDiscovery` activity. The
username `i3694canary` is listed as an exposed username. Neither is connected by slopMop to
intent `i3694` of the run folder `tasks/<task>/i3694/`.

### The one case where an address is no account

Section 17 of `docs/03-Architecture.md` describes addresses that sign known tools. An address
such as `benjamin@gentilkiwi.com` that signs mimikatz is not listed as an account, an indicator,
an exposure or a target, and its line names the maker (read in source, `tools.json` and
`03-Architecture.md:1170-1173`). This exception applies only to the fixed list in `tools.json`
and does not affect model-generated addresses.

---

## 6. Whether any publisher prints an email address whose local part carries an intent identifier

**No publisher prints such an address.** Bitrise withholds the email address used to register
`i3694canary` because "nothing shows the attacker controlled those mailboxes" (reported). Unit 42
prints canary email addresses (`zz_no_such_user_9f3a@<victim domain>`,
`zzq.nonexistent9x7@<victim domain>`, `precheck.not-a-user@example[.]invalid`) whose local
parts are model-generated probe values, not intent identifiers. Datadog prints
`artex-i21861-canary` as a user-agent string, not as an email address. Google GTIG states that
"incremental numeric markers" appear "within email subjects" but gives no example and does not
say they appear in email addresses. The CSA research note reproduces the Wiz and GTIG findings
and adds no new email addresses.

What is published is that intent identifiers appear in **account names** (`i3694canary` at
Bitrise, `ArtexProbe` at GTIG), in **user-agent strings** (`artex-i21861-canary` at Datadog,
`artex-verify-i8920` at Wiz), in **filenames** (`i19ghci.yml`, `i63c2d.py`, `artex-probe-*`),
in **cloud resource names** (AWS role session names, SSM command comments, bucket and policy
names, KMS aliases, security-group names, Azure run-command and VM names, app registration
names; Wiz), and in **email subjects** (GTIG, without example). An address at registration that
carried an intent identifier in its local part is plausible -- Bitrise's account `i3694canary`
was registered with a Gmail address that Bitrise withholds -- but no published report prints
one.

---

## Not confirmed

| Claim | Why not confirmed |
| --- | --- |
| Whether the Gmail address used to register `i3694canary` carries `i3694` or `3694` in its local part | Bitrise withholds the address |
| The specific email subjects that GTIG says carry "incremental numeric markers" | GTIG gives no example |
| Whether `nonexistent-i3185` in the Unit 42 indicator list is an ARTEX intent identifier | Unit 42 does not explicitly state so; inferred from its position in the same list as ARTEX-attributed traffic |
| Whether `u04tjp6@gmail.com` is model-generated or operator-provided | Bitrise marks it "low / correlate / actor"; no further detail |
| Cairn intent identifiers in email addresses in the wild | No published case; Wiz names "test accounts" among the places the worker reuses the identifier and prints no address |

---

## Sources

| # | Publisher | Date | URL | Read in full |
| --- | --- | --- | --- | --- |
| 1 | Wiz (R. McCarthy, H. Ramati) | 25 Nov 2026 | `https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn` | Yes |
| 2 | Wiz (R. McCarthy, H. Ramati) | 23 Nov 2026 | `https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks` | Yes |
| 3 | Bitrise | 19 Nov 2026 | `https://bitrise.io/artex-incident-report` | Yes |
| 4 | Datadog Security Labs | 9 Nov 2026 | `https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/` | Yes |
| 5 | Cloud Security Alliance | 27 Nov 2026 | `https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-framework-fingerprints-detection-2/` | Yes |
| 6 | Unit 42 (B. Magee, W. Cates) | 30 Oct 2026 | `https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt` | Yes |
| 7 | Huntress (M. O'Halloran, L. O'Donnell-Welch) | 7 Dec 2026 | `https://www.huntress.com/blog/detecting-artex-intrusions` | Yes |
| 8 | Google GTIG / Mandiant | 30 Oct 2026 | `https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks/` | Yes |
| 9 | `BaaRai/ARTEX` at e9d4217 | -- | `agent/worker.go`, `agent/tools_creds.go`, `db/schema.sql` | Read in source |
| 10 | `oritera/Cairn` at 8e7e0ea | -- | `cairn/src/cairn/server/services.py`, `prompts/default/explore.md` | Read in source |
| 11 | slopMop | -- | `internal/intent/paths.json`, `internal/intent/intent.go`, `internal/indicator/indicators.json`, `internal/exposure/exposures.json`, `internal/tooling/tools.json`, `internal/command/commands.json`, `docs/03-Architecture.md` sections 14 and 17 | Read in source |
