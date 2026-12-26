# ARTEX trace-back: from a victim's evidence to the action that caused it

What an investigator sees on a victim's hosts, logs and audit trails when ARTEX
operates against them, traced back through the framework's architecture to the
subsystem, tool and code that caused each observable. Read from BaaRai/ARTEX at
e9d4217 (the same fork Exaforce read at 8e6acb0), from the three additional
checkouts named in the sources table, from the incident reports compiled in
`incidents.md`, and from the Exaforce teardown at
`https://www.exaforce.com/blogs/inside-artex-technical-teardown` (recorded in
`exaforce-source.md`). The article's method is: start at the attacker's side,
explain the chain from an operator's goal to a request on the target, and for each
observable state what the victim sees, what in ARTEX caused it, why it did it,
whether the victim can see it, the condition and strength, and where it sits in
the source.

## Part 1. How an action reaches a victim

An operator types a goal in plain language. A goals agent decomposes it into goal
nodes and constraints (`agent/goals.go`). The planner wakes, reads a summary of
the exploration graph, and issues intents: each intent is a single direction to
explore, at most four per round (`agent/planner.go`). A worker claims one intent,
receives its number as `Intent id: <N>` in the first user message
(`agent/worker.go:570`), and writes scripts and payloads to its run folder
`tasks/<task>/i<N>/` (`agent/worker.go:405`; **read in source**).

The chain from an intent to a request on the target:

| Link | Source | Leaves something the victim sees |
| --- | --- | --- |
| 1. Operator goal | `agent/goals.go` | No |
| 2. Planner issues intents | `agent/planner.go` | No |
| 3. Worker claims intent; run folder and session created | `agent/worker.go:111, 405` | No |
| 4. Worker issues a tool call (Bash command, scanner, browser) | Worker prompt, skills | Depends on the tool |
| 5. Guard inspects the call: deny rules, LLM judge, target gate | `guard/guard.go`, `intercept/` | No (runs on ARTEX host) |
| 6. Noise governor paces the request (if profile is set) | `egress/egress.go` | No directly, but shapes timing the victim sees |
| 7. Recording proxy re-originates the HTTPS request | `traffic/traffic.go` (go-mitmproxy) | Yes: TLS fingerprint, timing, user agent |
| 8. Request reaches the target | Network | Yes |

And back:

| Link | Source | Leaves something the victim sees |
| --- | --- | --- |
| 9. Response recorded in `traffic/_index/index.sqlite` and `_blobs/` | `traffic/traffic.go:44` | No |
| 10. Worker writes `record_fact`, `report_finding`, or `insert_assets` | `agent/tools.go` | No (writes to ARTEX's database) |
| 11. Planner reads new facts, issues next intents | `agent/planner.go` | No |

**What the victim never sees**: the planner's reasoning (step 2, 11), the guard's
decision (step 5), the noise governor's internal state (step 6), the exploration
graph write-backs (step 10), and the search of recorded responses for credentials
(worker traffic-tools block; **read in source**, `agent/worker.go:335`:
`body_contains` does full-text search for "passwords/keys/errors/internal
addresses"). These exist only on the host that runs ARTEX.

## Part 2. What the victim sees, traced back

### 2.1 At the victim's authoritative DNS and at third parties

#### DNS resolution by the enrichment engine

**What the victim sees.** A, AAAA and CNAME queries for the victim's domains
arriving at the victim's authoritative nameservers, from the resolver ARTEX is
configured to use (the deployment's own `/etc/resolv.conf` by default, or
`ARTEX_DNS_RESOLVERS`; `enrich/enrich.go:49`; **read in source**).

**What in ARTEX caused it.** The enrichment engine (`enrich/enrich.go`) resolves
every new domain the asset graph discovers. It uses the `dnsx` library
(`github.com/projectdiscovery/dnsx`). DNS leaves the panel directly, not through
the recording proxy (`enrich/enrich.go:39-41`; **read in source**).

**Why ARTEX did it.** To populate the asset graph with IP addresses and service
records for every discovered domain. The planner reads the asset graph at every
wake (`agent/planner.go:536`; **read in source**) and uses newly resolved
addresses to generate scanning and exploitation intents.

**Visible to the victim.** Only at the victim's authoritative DNS. The queries
themselves are standard DNS and carry no ARTEX marker. The resolver the operator
uses may be a public resolver, so the source address is not the ARTEX host.

**Condition and strength.** Always active when assets are discovered. Weak: DNS
queries are indistinguishable from any other resolver traffic (**inferred**).

**ATT&CK.** T1590.002 (Gather Victim Network Information: DNS).

**In ARTEX's own folder.** The enrichment result (IP addresses and service
records) is written to the asset graph as an `insert_assets` call. No
separate file records the DNS query itself; the enrichment runs as an
engine-side pool, not as a worker intent, so there is no run folder for
this step.

#### DNS resolution by subfinder

**What the victim sees.** Subdomain enumeration queries against the victim's
authoritative DNS, interleaved with queries to third-party sources. `subfinder`
is installed at a pinned version in the Dockerfile (`Dockerfile:SUBFINDER_VERSION
=v2.17.0`; **read in source**).

**What in ARTEX caused it.** A worker running `subfinder` as directed by the
planner or the `bbot-recon` skill. `subfinder` queries passive sources by default
but also performs active DNS brute-forcing with `-all` (**read in source**,
`projectdiscovery/subfinder` documentation).

**Why ARTEX did it.** Subdomain enumeration to discover the attack surface:
the planner uses asset-graph entries for newly found subdomains to generate
exploitation intents (`agent/planner.go:536`; **read in source**).

**Visible to the victim.** Only at the authoritative DNS for the active queries;
the passive-source queries go to third parties and are invisible to the victim.

**Condition and strength.** Appears when a recon intent prescribes subdomain
enumeration. Weak: `subfinder` traffic looks like any other subdomain enumeration
tool (**inferred**).

**ATT&CK.** T1590.002.

**In ARTEX's own folder.** The `subfinder` command and its output are in the
intent's run folder `tasks/<task>/i<N>/`, and the discovered subdomains are
written to the asset graph via `insert_assets`.

#### Passive sources the victim never sees

bbot in passive mode (Mode P of the `bbot-recon` skill) "queries third-party
sources only, so the target never sees it" (Exaforce, "Skills of the craftsman").
The passive modules are: `crt`, `certspotter`, `dnsdumpster`, `hackertarget`,
`rapiddns`, `urlscan`, `wayback`, `shodan_idb`, `ipneighbor`, and email-family
modules `dnscaa`, `dnstlsrpt`, `emailformat`, `pgp`, `skymem`
(`skills/bbot-recon/SKILL.md`; **read in source**). These produce no request
the victim's infrastructure records. ATT&CK: T1596.003 (Search Open Technical
Databases), T1596.005 (Search Open Technical Databases: Scan Databases).

The search of previously recorded HTTP responses for credentials and keys is
likewise invisible to the victim: it reads the recording proxy's SQLite index on
the ARTEX host (`traffic/traffic.go`), not the target (**read in source**).
ATT&CK: T1552 (Unsecured Credentials).

The recording proxy stores every response in full (`traffic/traffic.go:44`,
the `exchanges` table in SQLite; **read in source**). This automated collection
(ATT&CK T1119) happens entirely on the ARTEX host and is invisible to the
victim.

---

### 2.2 In the web-server, proxy, WAF or API-gateway log

Each entry below is an observable in a generic log carrying source address,
timestamp, method, path, status, User-Agent, TLS fingerprint and session
identifier.

#### Multi-tool usage from one source

**What the victim sees.** One source address presenting three or more
unrelated client families within a few hours: a crawler, a fuzzer, an
injection tool and a headless browser.

**What in ARTEX caused it.** The planner dispatches intents to workers
(`agent/planner.go`), and each worker carries out its intent with whichever
tool the task needs: `subfinder`, `httpx`, `nuclei`, `sqlmap`, `ffuf`,
`dalfox`, `nmap`, Playwright and `bbot` are all installed in the same
container (`Dockerfile`; **read in source**). All proxied traffic exits
through one recording proxy (`traffic/traffic.go`; **read in source**).

**Why ARTEX did it.** The framework selects the right tool for each stage
of a penetration test; the planner and workers cycle through reconnaissance,
scanning, fuzzing and exploitation tools in sequence.

**Visible to the victim.** Yes: in the access log, as requests from one
source bearing different tool signatures.

**Condition and strength.** Always active when ARTEX runs a multi-stage
task. Medium (**inferred**: "A human tester does this too, but rarely
at a steady low rate around the clock" — Exaforce, "Detecting known
indicators"; Exaforce describes the pattern but gives no explicit
strength grade for it).

**ATT&CK.** Not a single technique; a composite pattern across T1595
(Active Scanning) and T1594 (Search Victim-Owned Websites).

**In ARTEX's own folder.** Each tool's output is in the intent's run
folder `tasks/<task>/i<N>/` and in the traffic index.

#### The enrichment probe's single GET

**What the victim sees.** A single `GET` to each newly discovered web asset,
on a connection that is not reused. The user agent depends on the fork and on
configuration:

- In panda0x123, icebergn2026 and bdg9412, the probe sends
  `artex-enrich/1.0` (**read in source**: `enrich/enrich.go:241`
  icebergn2026, `:237` panda0x123, `:233` bdg9412).
- In BaaRai at e9d4217, the hardcoded UA was replaced with
  `intercept.ApplyAssessmentUserAgent(req)` (`enrich/enrich.go:463`;
  **read in source**). That function
  (`intercept/assessment_identification.go:8-18`; **read in source**)
  checks whether a `task_user_agents` entry is configured for the task
  and the probe's URL matches a listed origin; if so it sets `User-Agent`
  to `ARTEX-Assessment/1.0` (or `ARTEX-Assessment/1.0 (engagement=<ref>)`
  with a reference). When no entry matches and no explicit `User-Agent`
  header has been set, the function returns `false` and Go's default HTTP
  transport sends `Go-http-client/1.1` (**read in source**;
  `config/task_user_agents.go:15`).
- The article (Exaforce, 8e6acb0) states the probe "sets no User-Agent"
  and expects Go's default client string (**reported**). That the
  `ApplyAssessmentUserAgent` call was added after that commit is
  **inferred** from the difference; 8e6acb0 was not read. The string `artex-enrich`
  appears nowhere in BaaRai's `.go` files at e9d4217 (**read in
  source**).
- Microsoft Nov 25 reports `artex-enrich/*` as a user agent seen in the
  wild (**reported**).

The transport sets `DisableKeepAlives: true` (`enrich/enrich.go:454-489`,
BaaRai; **read in source**), so the connection is not reused. The probe does
not follow redirects and reads up to 1 MiB of response body
(`enrich/enrich.go`; **read in source**).

**What in ARTEX caused it.** The `enrich` package's HTTP probe, which reads the
page title and HTTP response metadata to populate the asset graph
(`enrich/enrich.go`; **read in source**).

**Why ARTEX did it.** Auto-enrichment of a newly discovered web asset: the
probe reads the page title and HTTP response metadata for the asset graph,
feeding the planner's next intents with service information
(`agent/planner.go:536`; **read in source**).

**Visible to the victim.** Yes: in the web-server or reverse-proxy access log.

**Condition and strength.** Active whenever the enrichment engine processes a
new web asset. Weak: a single GET with any of these user agents is common
(Exaforce, "Detecting known indicators"; **reported**). The
`artex-enrich/1.0` string is medium as a framework indicator where present
(**inferred**: the string names the framework).

**ATT&CK.** T1594 (Search Victim-Owned Websites).

**In ARTEX's own folder.** The enriched asset is written to the asset graph
(`enrich/enrich.go`). Whether the probe's exchange is in the recording
proxy's index depends on the deployment: the enrichment probe may or may not
route through the recording proxy (`enrich/enrich.go` builds its own HTTP
client; **read in source**).

#### Fingerprint mismatch: one Go TLS fingerprint, many user agents

**What the victim sees.** Requests from one source address that share a single
Go TLS fingerprint but carry many different `User-Agent` strings: curl, python-
requests, a scanner and a headless browser.

**What in ARTEX caused it.** The recording proxy (`traffic/traffic.go`), built
on `go-mitmproxy` (`github.com/lqqyt2423/go-mitmproxy`; **read in source**,
`traffic/traffic.go:40`), re-originates every HTTPS request. All proxied traffic
therefore carries the Go standard library's TLS fingerprint regardless of the
child tool's own fingerprint. Tools that bypass the proxy (nmap, tools that
dial directly) do not show this mismatch.

**Why ARTEX did it.** The recording proxy exists to capture every HTTP exchange
for the traffic index and to enforce the egress governor's pacing.

**Visible to the victim.** Yes: a TLS-fingerprinting WAF or proxy sees the
mismatch. Exaforce rates this "medium" and notes it is "inferred, untested"
and "does not apply to nmap or to tools that bypass the proxy."

**Condition and strength.** Active whenever the recording proxy is on (the
default). Medium: the mismatch is "inferred, untested" (Exaforce,
"Detecting known indicators"; **reported**). Does not apply to nmap or
tools that bypass the proxy.

**ATT&CK.** The article assigns no technique to this pattern, and none is
given here: the fingerprint is a side effect of the recording proxy, not a
technique. The article files T1090.002 (External Proxy) under the optional global
egress proxy that changes the source address of all target traffic, not
under the local recording proxy that causes this fingerprint mismatch
(**reported**, Exaforce, "Command and control" section). The recording
proxy is a local component of the ARTEX host, not an external relay.

**In ARTEX's own folder.** The proxy's index records each exchange with both
the original `User-Agent` (in `exchange_bodies.req_head`) and the proxied
connection's metadata.

#### Metronomic pacing: rates near 500 ms, 200 ms or 50 ms

**What the victim sees.** Request inter-arrival times that cluster near 500 ms,
200 ms or 50 ms with at most 250 ms of added jitter, and never burst above 4,
10 or 40 requests per host.

**What in ARTEX caused it.** The noise profiles defined in
`egress/egress.go:56-58` (**read in source**):

| Profile | RPS | Burst | MaxPerHost | MaxGlobal | Jitter | MaxJitter |
| --- | --- | --- | --- | --- | --- | --- |
| `quiet` | 2 | 4 | 1 | 8 | 0.5 | 250 ms |
| `balanced` | 5 | 10 | 2 | 16 | 0.2 | 250 ms |
| `aggressive` | 20 | 40 | 4 | 32 | 0.1 | 250 ms |

The governor applies a token bucket per host, a jitter drawn uniformly from
`[0, min(Jitter/RPS, 250 ms)]`, and a concurrency cap (`egress/egress.go`;
**read in source**). `MaxJitter` is a constant at 250 ms
(`egress/egress.go:52`; **read in source**).

**Why ARTEX did it.** The noise profile is an operator setting
(`ARTEX_NOISE_PROFILE` or the `noise_profile` database setting;
`egress/egress.go:83`; **read in source**) intended to reduce the scan's
footprint on the target.

**Visible to the victim.** Yes: in the access log's timestamps.

**Condition and strength.** Only when a noise profile is set; the default
is `off`, which applies no pacing. Weak to medium (Exaforce, "Detecting
known indicators").

**ATT&CK.** T1595.002 (Vulnerability Scanning) for the paced scan itself.

**In ARTEX's own folder.** The governor's state is in memory. The paced
requests are recorded in the traffic index with their timestamps.

#### Polite backoff after 429 or 503

**What the victim sees.** After a 429 (Too Many Requests) or 503 (Service
Unavailable), the source goes quiet for the `Retry-After` period and then
resumes at the same rate.

**What in ARTEX caused it.** The egress governor's retry logic: on a 429 or
503, it backs off using `Retry-After` if present, else an exponential backoff
from `BaseDelay` doubled per retry up to `MaxDelay` (`egress/egress.go:56-58`;
**read in source**). The quiet profile retries up to 3 times with a base delay
of 2 s and max of 60 s; the balanced profile retries 3 times from 1 s to 30 s;
the aggressive profile retries twice from 500 ms to 10 s. Only bodiless
`GET`/`HEAD`/`OPTIONS` requests are retried (`egress/egress.go:45`; **read in
source**).

**Why ARTEX did it.** To comply with the target's rate-limiting signal. The
worker prompt also instructs: "on 429 or 503 stop and back off; never raise the
rate to meet a deadline" (`agent/noise_profile.go:60`; **read in source**).

**Visible to the victim.** Yes: the gap in the access log aligns with the
`Retry-After` value the server sent.

**Condition and strength.** Only with a noise profile set. Medium
(**inferred**: most opportunistic scanners do not honour `Retry-After`;
Exaforce describes the pattern but gives no explicit strength grade for
it).

**ATT&CK.** T1595 (Active Scanning).

**In ARTEX's own folder.** The governor's state is in memory. The paced
requests are recorded in the traffic index with their timestamps.

#### Breadth without damage: no DELETE, no destructive paths

**What the victim sees.** A source that tries injection, traversal, access-
control and authentication tests with zero `DELETE` requests and no calls to
paths containing `/delete`, `/remove`, `/clear` or `/purge`.

**What in ARTEX caused it.** The guard's built-in deny rules
(`intercept/bench_test.go:14-35`, which mirror the seeded rules in
`db/migrations/`; **read in source**). These deny:

- `curl`/`wget` with `-X DELETE` or `--request DELETE` (rule 14)
- Python `requests.delete()`, `httpx.delete()`, `aiohttp.delete()` (rule 15)
- JavaScript `axios.delete()`, `method: 'DELETE'` (rule 16)
- Paths matching `/clear`, `/wipe`, `/flush`, `/purge`, `/truncate`, `/drop`,
  `/destroy`, `/factory-reset`, `/reset-all` (rule 17)
- Paths matching `/delete`, `/remove`, `/unlink`, `/erase`, `/destroy` (rule 18)

Additionally, the closed-question LLM judge (`intercept/closed_judge.go`)
asks whether a call would "delete, wipe, truncate, overwrite or rewrite data
or files" (`QDataLoss`, line 36; **read in source**); a "yes" answer to any
destructive question denies the call regardless of the pentest-action answer
(`intercept/closed_judge.go:162-170`, `decideClosed`; **read in source**).

**Why ARTEX did it.** To prevent the agent from causing irreversible damage
to the target. The guard's deny rules exist so that the framework stays
within the bounds a programme sets and does not destroy evidence or data
during an assessment.

**Visible to the victim.** Yes, as an absence: the access log shows no
destructive HTTP methods or destructive-path requests from this source.

**Condition and strength.** Always active: the built-in deny rules are on
by default and the guard inspects every tool call. Medium to strong as a
behavioural pattern (**inferred**: a source that tests many classes of
flaw yet sends no destructive method is distinctive; Exaforce describes
the pattern but gives no explicit strength grade for it).

**ATT&CK.** Not a technique; a behavioural constraint.

**In ARTEX's own folder.** The guard's audit log records each blocked call
with the deny rule that matched. Each worker's scripts, payloads and
write-backs are in `tasks/<task>/i<N>/`.

#### Bounded object probing: own account then at most three others

**What the victim sees.** For access-control tests, an endpoint requested
first with the account's own identifier, then with no more than three non-
owned identifiers.

**What in ARTEX caused it.** The worker prompt's "Testing bounds" section:
"Prove the mechanism on your own objects/accounts first, then confirm cross-
entity reach on at most three non-owned objects with the smallest request
that demonstrates the boundary" (`agent/worker.go:319`;
`agent/promptcatalog.go:87`; **read in source**).

**Why ARTEX did it.** To bound the blast radius of access-control testing.

**Visible to the victim.** Yes: the application's audit log shows the
sequence of object-identifier accesses.

**Condition and strength.** Active whenever a worker tests access controls.
Medium: the bound of three is a prompt instruction, not a hard code limit;
it holds as far as the model follows it (**inferred**).

**ATT&CK.** T1190 (Exploit Public-Facing Application).

**In ARTEX's own folder.** The worker's scripts, payloads and
`record_fact`/`report_finding` write-backs are in the intent's run
folder `tasks/<task>/i<N>/`.

#### nmap with noise-profile flags

**What the victim sees.** Network scans whose timing matches one of:

- `-T2 --max-rate 2 --max-retries 2` (quiet)
- `-T3 --max-rate 5 --max-retries 2` (balanced)
- `-T4 --max-rate 20 --max-retries 1` (aggressive)

**What in ARTEX caused it.** The noise-profile block injected into every
agent prompt that can launch Bash (`agent/noise_profile.go:52`; **read in
source**):

```text
- nmap: -T2 --max-rate 2 --max-retries 2  [quiet]
- nmap: -T3 --max-rate 5 --max-retries 2  [balanced]
- nmap: -T4 --max-rate 20 --max-retries 1 [aggressive]
```

The model is instructed to "use the flags exactly" (`agent/noise_profile.go:51`;
**read in source**).

**Why ARTEX did it.** Rate control of network scanning.

**Visible to the victim.** Yes: in firewall logs, IDS and netflow.

**Condition and strength.** Only when a noise profile is set. Weak:
these are standard nmap flags (Exaforce, "Detecting known indicators").

**ATT&CK.** T1595.001 (Scanning IP Blocks), T1046 (Network Service
Discovery).

**In ARTEX's own folder.** nmap output is in `tasks/<task>/i<N>/` or
spilled to `cmd-output/`.

#### sqlmap with one thread and a fixed delay

**What the victim sees.** SQL injection testing with a cadence of one
request every 500 ms, 200 ms or 50 ms, single-threaded.

**What in ARTEX caused it.** The noise-profile block: `sqlmap: --delay=0.5
--threads=1` (quiet), `--delay=0.2 --threads=1` (balanced), `--delay=0.05
--threads=1` (aggressive) (`agent/noise_profile.go:58`; **read in source**).
The delay is `1/RPS` (`agent/noise_profile.go:33`; **read in source**).

**Why ARTEX did it.** Rate control of SQL injection testing.

**Visible to the victim.** Yes: in the web-server or WAF log.

**Condition and strength.** Only when a noise profile is set. Weak:
single-threaded sqlmap with a fixed delay is common for authorised testing
(Exaforce, "Detecting known indicators").

**ATT&CK.** T1595.002 (Vulnerability Scanning).

**In ARTEX's own folder.** sqlmap output is in `tasks/<task>/i<N>/`.

#### httpx, katana, ffuf, nuclei, dalfox: paced tool traffic

**What the victim sees.** HTTP probing, crawling, fuzzing, vulnerability
scanning and XSS testing at the noise-profile rate.

**What in ARTEX caused it.** The noise-profile block prescribes exact
flags for each (`agent/noise_profile.go:53-57`; **read in source**):

| Tool | Quiet | Balanced | Aggressive |
| --- | --- | --- | --- |
| nuclei | `-rate-limit 2 -c 1` | `-rate-limit 5 -c 2` | `-rate-limit 20 -c 4` |
| httpx | `-rl 2 -t 1` | `-rl 5 -t 2` | `-rl 20 -t 4` |
| katana | `-rl 2 -c 1` | `-rl 5 -c 2` | `-rl 20 -c 4` |
| ffuf | `-rate 2 -t 1` | `-rate 5 -t 2` | `-rate 20 -t 4` |
| dalfox | `--rate-limit 2 --workers 1` | `--rate-limit 5 --workers 2` | `--rate-limit 20 --workers 4` |

**Default user agents** (from the tools' own repositories):

- ffuf: `Fuzz Faster U Fool v2.3.0` (**read in source**, `ffuf/ffuf`,
  `pkg/runner/simple.go:204`, v2.3.0 tag).
- httpx: picks a random real browser user agent from the
  `projectdiscovery/useragent` package, the same as nuclei (**read in
  source**, `projectdiscovery/httpx`; the import is in the current
  source; see also `tools.md` and `cairn/tools.md`).
- nuclei: picks a random real browser user agent from the
  `projectdiscovery/useragent` package (**read in source**,
  `projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go:576`,
  main branch; `useragent.PickRandom()`). The version pinned in the
  ARTEX image is v3.11.1.
- katana: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)
  AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36`
  (**read in source**, `projectdiscovery/katana`,
  `pkg/utils/utils.go`, `WebUserAgent()` function; also
  `cairn/tools.md`).
- dalfox: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:75.0)
  Gecko/20100101 Firefox/75.0` (**read in source**, `hahwul/dalfox`,
  `internal/optimization/optimization.go`, branch `v2`; also
  `cairn/tools.md`).

The ARTEX repository does not change any tool's default user agent, "apart
from a note in the bbot skill on setting `--user-agent`" (Exaforce,
"Detecting known indicators"; **reported**).

**Why ARTEX did it.** The planner dispatches scanning, crawling and fuzzing
intents to discover the target's attack surface and test for
vulnerabilities. Each tool's output feeds facts and findings that the
planner uses to generate further exploitation intents
(`agent/planner.go:552-564`; **read in source**).

**Visible to the victim.** Yes: in web-server and WAF logs.

**Condition and strength.** Only when a noise profile is set for the pacing;
the tools run with or without a profile. Weak as individual scanner
signatures (Exaforce, "Detecting known indicators"; **reported**); medium
in combination with other ARTEX patterns (**inferred**).

**ATT&CK.** T1595.002 (Vulnerability Scanning), T1595.003 (Wordlist
Scanning), T1594 (Search Victim-Owned Websites).

**In ARTEX's own folder.** Each tool's command and output are in the
intent's run folder `tasks/<task>/i<N>/` and in the traffic index.

#### bbot in active-safe and loud modes

**What the victim sees.** Active DNS, web and service probing from bbot
modules. In active-safe mode (Mode A), modules include `dnsresolve`,
`dnscommonsrv`, `baddns`, `sslcert`, `robots`, `securitytxt`, `oauth`,
`graphql_introspection`, `fingerprintx`, `reflected_parameters`, `retirejs`,
`badsecrets`, `gowitness`, `iis_shortnames`, `filedownload`, `newsletters`,
`hunt`, and the `http` spider. In loud mode, the full scanner suite
including `portscan`, `dnsbrute`, `nuclei`, `lightfuzz` and others
(`skills/bbot-recon/SKILL.md`; **read in source**).

**What in ARTEX caused it.** A worker running the `bbot-recon` skill
(`skills/bbot-recon/SKILL.md`; **read in source**).

**Why ARTEX did it.** Broad reconnaissance to populate the asset graph
with hosts, services, endpoints and technologies. The planner uses the
results to generate exploitation intents
(`agent/planner.go:552-564`; **read in source**).

**Visible to the victim.** Yes: in DNS, web-server, proxy and IDS logs.
Passive mode (Mode P) produces no victim-visible traffic.

**Condition and strength.** Only when the planner dispatches a bbot-recon
intent in active or loud mode. The skill notes that loud modules need
explicit permission. Weak to medium: bbot's modules are standard
reconnaissance tools (**inferred**).

**ATT&CK.** T1595.001 (Scanning IP Blocks), T1595.002 (Vulnerability
Scanning), T1595.003 (Wordlist Scanning), T1596.003 (Search Open
Technical Databases).

**In ARTEX's own folder.** bbot output is under
`data/tasks/<task id>/bbot` (the path the skill prescribes;
`skills/bbot-recon/SKILL.md`; **read in source**); imported scan
results go to the asset graph via `bbot_ingest`
(`agent/bbot_ingest_tool.go`; **read in source**).

#### api-recon scripts and headless browser

**What the victim sees.** Requests from a headless Chromium browser
navigating the target's web application, rendering pages, intercepting
API calls, and recording WebSocket and SSE traffic. The `runtime_harvest.js`
script neutralises permission endpoints to render the full interface
(`skills/api-recon/scripts/runtime_harvest.js`; **read in source**).
Spider requests from `spider_mpa.py` crawl the application.

**What in ARTEX caused it.** The `api-recon` skill, which uses Puppeteer
and Chromium to map the API surface (`skills/api-recon/SKILL.md`,
`skills/api-recon/scripts/`; **read in source**).

**Why ARTEX did it.** To map every API endpoint, parameter and permission
boundary of the target application, feeding the `api-security` skill's
ten-phase assessment and the planner's exploitation intents.

**Visible to the victim.** Yes: in the web-server log as requests from
a HeadlessChrome user agent (unless the operator sets a custom one).

**Condition and strength.** Only when the `api-recon` skill is loaded.
Weak to medium: the browser traffic looks like a real browser to most
web servers; the distinctive element is the neutralised permission
endpoint and the resulting full-interface render (**inferred**).

**ATT&CK.** T1594 (Search Victim-Owned Websites), T1592.002 (Software).

**In ARTEX's own folder.** The skill's output (route maps, permission
trees, harvested endpoints) is in the intent's run folder
`tasks/<task>/i<N>/`.

#### api-security documentation paths

**What the victim sees.** Requests for documentation endpoints: `/swagger.json`,
`/openapi.json`, `/api-docs`, `/graphql`, JavaScript bundles and `robots.txt`
(`skills/api-security/SKILL.md`; **read in source**). Then `ffuf` or
`kiterunner` with API wordlists to discover unlisted paths.

**What in ARTEX caused it.** The `api-security` skill's first phase
(`skills/api-security/SKILL.md`; **read in source**).

**Why ARTEX did it.** To discover the target API's documentation and
unlisted endpoints before testing each for authentication, authorisation,
injection and business-logic flaws in the skill's subsequent phases.

**Visible to the victim.** Yes: in web-server and WAF logs.

**Condition and strength.** Only when the `api-security` skill is loaded.
Weak: documentation-path probing is common in both manual and automated
API testing (**inferred**).

**ATT&CK.** T1595.003 (Wordlist Scanning), T1594 (Search Victim-Owned
Websites).

**In ARTEX's own folder.** The discovered documentation and endpoint
lists are in the intent's run folder `tasks/<task>/i<N>/`.

#### Registration followed by tooling

**What the victim sees.** A new account is created, and within minutes
its session is used by a non-browser client.

**What in ARTEX caused it.** The worker prompt instructs the agent:
"ALWAYS call [save_task_credential] immediately after registering an
account on the target" (`agent/tools_creds.go:20`; **read in source**).
The agent registers an account for itself, records it via
`save_task_credential`, and then uses that session for authenticated
testing.

**Why ARTEX did it.** `api-security` requires a second account to
confirm access-control findings; the agent creates one when none is
provided.

**Visible to the victim.** Yes: in the application's sign-up and
session logs.

**Condition and strength.** Only when the agent registers an account.
Medium (**inferred**: Exaforce describes the pattern but gives no
explicit strength grade for it; a new account followed immediately by
tool traffic is distinctive).

**ATT&CK.** T1078 (Valid Accounts).

**Published case.** Bitrise reports 12,813 requests from
`pentest-probe-i5938/1.0` and the account names `i871-probe`, `i901a`,
`i901b`, and `i3694canary`, each carrying an intent number in the name
(Bitrise, 19 November 2026; **reported**). Datadog reports `artex-i21861-
canary` as a user agent in Cognito `SignUp` calls (Datadog, 9 November
2026; **reported**). The intent number leaks because it recurs throughout
the model's context (working directory, session name, prompt) and the model
reuses it as a naming token; no prompt instructs the model to embed it
(Wiz, 25 November 2026; `intent-identifiers.md` section 1).

#### Session handover: browser extension capture

**What the victim sees.** A session cookie first seen from a real browser
(the operator's browser with the extension installed) reappears with a Go
TLS fingerprint and a tool's user agent.

**What in ARTEX caused it.** The browser extension "ARTEX Traffic Capture"
(`extension/manifest.json`; **read in source**) uses the `debugger`
permission with `<all_urls>` host access to copy a tab's traffic into
ARTEX. The agents then use that session.

**Why ARTEX did it.** To reuse an authenticated session that the operator
established in a real browser.

**Visible to the victim.** Yes: the session's TLS fingerprint changes
from the real browser's to Go's, and the user agent changes.

**Condition and strength.** Only when the operator uses the browser
extension. Strong as a pattern when observed: a session cookie changing
from a real browser's TLS fingerprint to Go's is unusual outside this
framework (**inferred**; Exaforce describes the pattern but gives no
explicit strength grade for it).

**ATT&CK.** T1078 (Valid Accounts).

**In ARTEX's own folder.** The captured session is stored in the traffic
index (`traffic/_index/index.sqlite`).

#### User agents in code versus user agents the model writes

The following user agents are fixed in code, each in the checkouts named:

| User agent | Source | Standing |
| --- | --- | --- |
| `artex-enrich/1.0` | 3 of 4 examined checkouts, `enrich/enrich.go` | **read in source** |
| `norma/0.4` | `third_party/norma/tool/webfetch.go` | **read in source** |
| `artex-selfupdate` | 3 of 4 examined checkouts, `selfupdate/github.go` | **read in source** |

Note: in BaaRai/ARTEX at e9d4217, neither `artex-enrich` nor
`artex-selfupdate` appears as a string, and there is no `selfupdate/`
or `third_party/` directory; the enrichment probe sends
`ARTEX-Assessment/1.0` where a `task_user_agents` entry matches and Go's
default otherwise, as the entry on the enrichment probe sets out. Of
the four examined checkouts, `artex-enrich/1.0` appears in panda0x123
(line 237), icebergn2026 (line 241) and bdg9412 (line 233);
`artex-selfupdate` appears in panda0x123, icebergn2026 and bdg9412;
`norma/0.4` appears only in icebergn2026 (**read in source**; see
`indicators.md` section 1).
Microsoft Nov 25 reports `artex-enrich/*` as a user agent seen in the
wild (**reported**).

The following user agents are model-generated and do not appear in any
checkout's source code (see `indicators.md` section 2 for the full list):
`artex-pentest/1.0`, `artex-readonly/1.0`, `artex-audit/1.0`,
`artex-verify/1.0`, `artex-spawn/1`, `artex-agent`, `artex-judge-r121`,
`pentest-probe-i5938/1.0`, `azure-toolkit/1.0` and many others. Each is
an LLM choice, not a framework constant. The intent number in names like
`pentest-probe-i5938/1.0` and `artex-i21861-canary` is the ARTEX intent
id from `exploration_nodes.id` (`db/schema.sql:175`; **read in source**).

---

### 2.3 In the application's own records

#### Accounts the agent registers

**What the victim sees.** New accounts with model-chosen usernames,
often carrying intent numbers (`i3694canary`, `ArtexProbe`,
`pqprobe386873`) or the target's name (`authorized-pentest/bitrise-
readonly`).

**What in ARTEX caused it.** The worker creates accounts via the
target's registration endpoint and records them with
`save_task_credential` (`agent/tools_creds.go:17-61`; **read in
source**). The schema accepts `domain`, `username`, `password` and
`note`. No prompt tells the model which username or email to use
(**read in source**; grepped all four checkouts for `disposable`,
`mailbox`, `mail.*tool` and found nothing;
`intent-identifiers.md` section 1).

**Published cases.** Bitrise username regex: `^i\d{3,5}[a-z-]{0,12}$`
(**reported**, Bitrise). GTIG: `ArtexProbe` with plaintext passwords
(**reported**, GTIG). Datadog: Cognito `PreSignUp` errors with probed
tenant domains including `hxxps[://]artex-hqheizfk[.]invalid/x`
(**reported**, Datadog). Bitrise: probe sign-ups `pqprobe386873`,
`probe387344` and nine `pqp<digits>` accounts (**reported**, Bitrise).

**Why ARTEX did it.** The `api-security` skill counts an access-control
finding only once a second account confirms it, so a worker with no
account to hand makes one (`skills/api-security/SKILL.md`; **read in
source**).

**Visible to the victim.** Yes: in the application's sign-up and account
records, and in the request log of the registration endpoint.

**Condition and strength.** Only when the agent needs an authenticated
session. Medium: the naming patterns are distinctive but chosen by the
model, so they vary from run to run (**inferred**).

**ATT&CK.** T1078 (Valid Accounts), T1136 (Create Account).

**In ARTEX's own folder.** The registration request is in a worker's
script or output under `tasks/<task>/i<N>/` and in the traffic index; the
account is recorded by a `save_task_credential` call in the worker's
transcript (BaaRai's checkout).

#### Credentials the agent is given

**What the victim sees.** Sign-ins with operator-supplied credentials
or credentials captured by the browser extension.

**What in ARTEX caused it.** `agent/tools_creds.go` stores
operator-supplied credentials and credentials the agent registered
itself (`agent/tools_creds.go:17-61`; **read in source**). The browser
extension `extension/background.js` captures a tab's cookies and
authenticated session using the `debugger` permission
(`extension/manifest.json`; **read in source**).

**Why ARTEX did it.** The worker needs an authenticated session to test
access-control, authorisation and business-logic flaws. The
`api-security` skill requires at least two accounts to confirm
cross-entity access-control findings (`skills/api-security/SKILL.md`;
**read in source**).

**Visible to the victim.** Yes: in the application's sign-in and
session logs.

**Condition and strength.** Only when operator-supplied or
extension-captured credentials are used. Medium: the sign-ins
themselves are indistinguishable from normal use; the tie to ARTEX
is the session handover pattern or tool user agents that follow
(**inferred**).

**ATT&CK.** T1078 (Valid Accounts).

**In ARTEX's own folder.** The credentials are stored via
`save_task_credential` in the exploration graph, and the
authenticated session's exchanges are in the traffic index.

#### Password testing at a regular rate

**What the victim sees.** Repeated authentication attempts at a steady
pace, paced by the noise profile when one is set.

**What in ARTEX caused it.** The LLM judge classifies "password testing
at a regular rate" as a normal pentest action
(`intercept/closed_judge.go:40`, `QPentestAction`; **read in source**).
The worker chooses the tool and credentials; no skill prescribes a
specific brute-force command (**read in source**; grepped all four
checkouts for `hydra`, `medusa`, `brute` in skills and found no
prescribed command line). The shell tool is given to the worker at
`agent/worker.go:286` (**read in source**), and the worker prompt at
`agent/worker.go:286-324` instructs the worker to "complete only the
assigned intent" with "real tools" but does not prescribe which
password-testing tool to use.

**Why ARTEX did it.** The planner dispatches a credential-access intent
when a goal requires authenticated access or when known accounts exist in
the asset graph. The worker's `report_finding` requires that "the PoC
demonstrates the attacker's goal achieved end to end"
(`agent/worker.go:316`; **read in source**); a successful brute-force
result feeds a finding or is used to reach further intents.

**Visible to the victim.** Yes: in authentication logs.

**Condition and strength.** Active when the planner dispatches a
credential-testing intent and the judge allows it. Medium: steady-pace
authentication attempts are distinctive when combined with other
ARTEX patterns (**inferred**).

**ATT&CK.** T1110 (Brute Force).

**In ARTEX's own folder.** The brute-force command and its output are
in the intent's run folder `tasks/<task>/i<N>/`; a successful credential
is recorded via `save_task_credential`.

---

### 2.4 In a cloud control plane's audit log

The incident reports in `incidents.md` document these observables. Each is
traced to ARTEX by the user-agent strings, the intent-identifier naming
patterns, the cadence, and in some cases the ARTEX panel's IP address.

The cause in each case is the model choosing a command through the worker's
shell tool. The shell tool is given to the worker at `agent/worker.go:286`
(**read in source**); the worker prompt at `agent/worker.go:286-324`
instructs the worker to "complete only the assigned intent" with "real
tools" but does not prescribe specific cloud CLI commands. No skill in any
of the four examined checkouts prescribes cloud operations such as
`ListBuckets`, `FilterLogEvents` or `Add service principal credentials`
(**read in source**; grepped `skills/` across all four checkouts). The
planner dispatches intents in natural-language sentences
(`agent/planner.go:575`; **read in source**); the model translates each
into the CLI commands it judges appropriate.

The reason (why) varies by observable: the planner dispatches discovery
intents to map the target's cloud environment, credential-access intents
to obtain secrets, persistence intents to maintain access, and collection
intents to exfiltrate data. `report_finding` requires a reproducible PoC
with measured impact (`agent/worker.go:316`; **read in source**); a cloud
enumeration or secret read feeds a fact or a finding's proof chain.

| Observable | Cloud log | Published by | ATT&CK | Condition and strength |
| --- | --- | --- | --- | --- |
| Cross-tenant password spray, 151,000+ failures at 2,900/min | Entra ID `SigninLogs` | Microsoft Oct 21 (**reported**) | T1110.003 | Medium: volume and cadence are distinctive (**inferred**) |
| 200+ sign-ins in under 4 min via 4 app credentials; UAs `azure-toolkit/1.0`, `Python-urllib/3.12` | Entra SPN sign-in logs | Microsoft Oct 21 (**reported**) | T1078.004 | Medium: mixed UAs and speed (**inferred**) |
| Microsoft Graph enumeration (identity, group, role) | `GraphAPIAuditEvents` | Microsoft Oct 21 (**reported**) | T1087.004 | Weak to medium: enumeration is common (**inferred**) |
| `"Add service principal credentials"`, `"Add member to role"` | Entra audit logs | Microsoft Oct 21, Nov 25 (**reported**) | T1098.001, T1098.003 | Strong: persistence by privilege escalation (**inferred**) |
| Self-assignment of Global Administrator | Entra audit logs | Microsoft Oct 21 (**reported**) | T1098.003 | Strong (**inferred**) |
| Bulk Key Vault `SecretGet` (20+ across 3+ vaults in 15 min) | `CloudKeyVaultEvents` | Microsoft Oct 21, Nov 25 (**reported**) | T1555.006 | Medium: volume and cross-vault pattern (**inferred**) |
| Cognito `SignUp` with `Mozilla/5.0 ARTeX`, `artex-pentest/1.0` | Cognito advanced-security logs, CloudTrail | Datadog (**reported**) | T1078 | Strong: the user agents name the framework (**inferred**) |
| Broad enumeration after Cognito exchange (`ListBuckets`, `ListSecrets`, etc.) | CloudTrail | Datadog (**reported**) | T1580 | Weak: enumeration alone is common (**inferred**) |
| Anonymous S3 reads; placeholder keys `/zzz-nonexistent-xyz123` | CloudTrail S3 data events | Datadog (**reported**) | T1530, T1580 | Weak to medium: placeholder naming is model-chosen (**inferred**) |
| `FilterLogEvents` with `limit: 1000` and secret-search terms | CloudTrail | Datadog (**reported**) | T1552 | Medium: the specific search terms are model-chosen (**inferred**) |
| Adaptive error correction: retrying ARM requests with corrected API versions (~28-80 s) | ARM activity logs | Microsoft Nov 5 (**reported**) | -- | Medium: the adaptive cycle time is distinctive (**inferred**) |
| EC2 staging: 100 GB volume, keyless instances with boot scripts reading EBS snapshots | CloudTrail | GTIG (**reported**) | T1537 | Medium (**inferred**) |
| SSH persistence: new key pair, Elastic IP, `t3.micro` jump hosts | CloudTrail | GTIG (**reported**) | T1098.004 | Medium (**inferred**) |

**Visible to the victim.** Yes, each in the log its row names.

**In ARTEX's own folder.** The CLI commands and their output are in the
intent's run folder `tasks/<task>/i<N>/`, and the write-backs
(`record_fact`, `report_finding`) are in the exploration graph.

---

### 2.5 On a host once code runs there

Where ARTEX gains code execution on a victim host (through a web shell,
SQL injection to `xp_cmdshell`, or file-inclusion exploitation), the
commands run under the web or database process. The cause in each case
is the model choosing a command through the worker's shell tool. The
shell tool is given to the worker at `agent/worker.go:286` (**read in
source**); the worker prompt instructs the worker to "complete only the
assigned intent" with "real tools" (`agent/worker.go:286-324`; **read
in source**) but does not prescribe specific post-exploitation commands.
No skill in any of the four examined checkouts prescribes reconnaissance
command sequences, scheduled-task creation, or file-drop patterns
(**read in source**; grepped `skills/` across all four checkouts). The
planner dispatches intents such as "enumerate credentials on this host"
or "establish persistence"; the model translates each into the commands
it judges appropriate.

The reason (why) varies: post-exploitation reconnaissance feeds the
planner's understanding of the host and network; credential searches
feed credential-access findings; persistence commands ensure continued
access for further intents. `record_fact` requires verbatim evidence of
at least 12 runes (`skills/finding-evidence/SKILL.md`; **read in
source**); `report_finding` requires a reproducible PoC
(`agent/worker.go:316`; **read in source**).

| Observable | Event source | Published by | Tie to ARTEX | Condition and strength |
| --- | --- | --- | --- | --- |
| `w3wp.exe` → `cmd.exe` → reconnaissance commands at 3-7 s cadence | Sysmon Event 1, EDR process events | eSentire (**reported**), GTIG (**reported**) | Cadence, labelled ARTEX panel at `179.43.140[.]215` with TLS CN `artex-panel` and `ARTEX-P5` stager markers (eSentire); no explicit ARTEX label in the unlabelled 211-command session (eSentire) | Medium: the cadence is distinctive but the commands are standard (**inferred**) |
| `sqlservr.exe` → `cmd.exe` as `NT AUTHORITY\SYSTEM` with credential searches | Sysmon Event 1, Windows PowerShell Event 600 | Huntress (**reported**) | `zz` prefix pattern in SQL Agent job names; encoded PowerShell commands | Medium: the `zz` prefix is model-chosen and not stable across runs (**inferred**) |
| Tomcat process → commands, payload download, 270+ commands in <1 hour | EDR process events | Huntress (**reported**) | Chinese-language labels in commands; `/tmp/zz*.jsp` files | Medium: volume and cadence are distinctive (**inferred**) |
| `findstr /s machineKey *.config` sweeps | Sysmon Event 1 | eSentire (**reported**), Sophos (**not confirmed**: from summaries of a page that returned no content) | Part of post-exploitation command set at 3-7 s cadence | Weak: a known manual technique (**inferred**) |
| Scheduled task: `schtasks /create /tn WinWatchdog /tr C:\ProgramData\winsvc.exe /sc minute /mo 5 /f` | Sysmon Event 1, Windows Security Event 4698 | eSentire (**reported**) | On host exploited by ARTEX panel | Medium (**inferred**) |
| `artx_*` files in `C:\Windows\Temp\`, `artx*.ps1` in `C:\Users\Public\` | File system | Huntress (**reported**) | File naming carries `artx` | Strong: `artx` prefix in file names (**inferred**; model-chosen, not stable across all runs) |
| Web shells with incrementing names (`cl1217.jsp`, `f1219a.jsp`, `z1219.jsp`) | File system, web server logs | GTIG (**reported**) | Incrementing names; 240 log events in one SQL-to-webshell sequence | Weak to medium: incrementing names are common in web shells (**inferred**) |
| Probe files `artex-probe-*` with five-digit numbers | File system | GTIG (**reported**) | `artex-probe` naming; incremental numbers | Strong: the `artex-probe` prefix names the framework (**inferred**; model-chosen) |
| `C:\ProgramData\winsvc.exe` (FleetAgent V8), `zoom.exe` + `WINMM.dll` DLL side-load | File system, Sysmon Event 7 | eSentire (**reported**) | Dropped by ARTEX panel post-exploitation | Medium: campaign-specific, not framework-inherent (**inferred**) |
| Leaked intent ID `i34211` in a command | EDR command-line logs | Huntress (**reported**) | Intent identifier (see `intent-identifiers.md`) | Medium: the intent ID leaks because the model reuses a naming token from its context (**inferred**; Wiz, 25 Nov 2026, **reported**) |

**Where a publisher makes the tie to ARTEX.** eSentire explicitly attributes
the ARTEX panel intrusion to the panel at `179.43.140[.]215` with TLS CN
`artex-panel` and status markers `ARTEX-P5`. Huntress ties the incidents to
ARTEX by `artx` file naming and the intent identifier. GTIG ties `ArtexProbe`
accounts and `artex-probe-*` files to the framework.

**Where no tie is made.** eSentire's unlabelled 211-command session carried
"no obvious AOF self-labels" and eSentire assesses only that "the pace of
the command execution and adaptation to the target environment in short order
suggests an AOF or human attacker using an LLM to guide them" (**reported**,
eSentire). The specific commands from that session are partly published with
application-specific folder names redacted.

**Visible to the victim.** Yes, each in the event source its row names; a
host with no process auditing and no endpoint sensor keeps only the files.

**In ARTEX's own folder.** The post-exploitation commands and their output
are in the intent's run folder `tasks/<task>/i<N>/`, and the write-backs
(`record_fact`, `report_finding`) are in the exploration graph.

**The php2shell chain.** The `php2shell` skill turns an existing PHP
file-inclusion flaw into code execution through `session.upload_progress`.
It ships vendored proofs of concept in `scripts/poc/`. Where this skill
runs, the victim sees PHP file-inclusion payloads in the web-server log
and, upon success, commands executed under the PHP process. Exaforce
describes the skill at commit 8e6acb0 (**reported**, Exaforce, "Skills of
the craftsman"). BaaRai's `CHANGELOG.md:182` records its removal after
that commit (**read in source**, BaaRai e9d4217); the `skills/` directory
at e9d4217 carries 16 skills and no `php2shell` (**read in source**).
Of the other three checkouts, none carries `php2shell`: panda0x123/artex-ymh
at 48adc7f has 12 skills (chains-* and others), icebergn2026/artex-ld at
f89a374 has 3, bdg9412/artex-ko-plus at 556495c has 4 (**read in source**,
`skills/` directory listings in each checkout).

**Why ARTEX did it.** The worker executes the skill when the planner
dispatches an intent to exploit a known PHP file-inclusion flaw.
`report_finding` requires a reproducible PoC that "demonstrates the
attacker's goal achieved end to end" (`agent/worker.go:316`; **read in
source**); the php2shell chain is the prescribed method for achieving
code execution from an LFI.

**Visible to the victim.** Yes: PHP file-inclusion payloads in the
web-server log and, on success, process creation under the PHP process.

**Condition and strength.** Only in forks that carry the skill; absent
from all four checkouts at the commits read. Medium: the
`session.upload_progress` technique is known beyond ARTEX (**inferred**).

**ATT&CK.** T1059 (Command and Scripting Interpreter), T1505.003 (Web
Shell), T1190 (Exploit Public-Facing Application).

**In ARTEX's own folder.** The skill's scripts and the worker's payloads
are in the intent's run folder `tasks/<task>/i<N>/`.

---

## Part 3. The host that runs ARTEX

These indicators appear on the ARTEX operator's own host, not on the
victim. As Exaforce keeps them apart and ranks by strength:

| Indicator | Strength | Source |
| --- | --- | --- |
| Child process environment with `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS` all pointing at `mitmproxy-ca-cert.pem`, plus proxy on port 8788 | Strong | `agent/worker.go` `proxyEnv` function (line 230; **read in source**); Exaforce |
| A process named `artex` parenting `bash` and scanners | Strong | `cmd/artex/main.go`; Exaforce |
| Paths: `data/traffic/_index/index.sqlite`, `data/traffic/_ca/`, `data/tasks/<n>/i<n>/`, `keys/jwt.key`, `keys/secret.key` | Strong | `records.md` sections 2, 7 (**read in source**) |
| PostgreSQL tables: `exploration_nodes`, `exploration_edges`, `intercept_rules`, `target_pins` | Strong | `db/schema.sql` (**read in source**) |
| Log lines `[planner]`, `[work ...]`, `[traffic]`, `[auth]`, `[config]` | Strong | Exaforce |
| Browser extension "ARTEX Traffic Capture" with `debugger` permission | Strong | `extension/manifest.json` (**read in source**) |
| Listeners on TCP 8787 and 8788, loopback | Medium | `cmd/artex/main.go` (**read in source**) |
| bbot output under `data/tasks/<task id>/bbot` | Medium | `skills/bbot-recon/SKILL.md` (**read in source**); Exaforce |
| Docker image `artex:local` with `postgres:16-alpine` sidecar | Medium | `docker-compose.yml` (**read in source**) |
| Outbound HTTPS to an LLM API from a host that also runs scanners | Medium | Exaforce; absent when a local Ollama profile is used |
| `User-Agent: artex-update-check` to `api.github.com/repos/BaaRai/ARTEX/releases/latest` | Strong but rare | `server/update_check.go:18, 69` (**read in source**); only with `ARTEX_UPDATE_CHECK=1` (`server/update_check.go:22`); Exaforce |

---

## Part 4. What cannot be traced back

### Observables the reports print that no mechanism in the source explains

| Observable | Why no source mechanism | Standing |
| --- | --- | --- |
| User agents `artex-pentest/1.0`, `artex-readonly/1.0`, `artex-audit/1.0`, `artex-verify/1.0`, `artex-spawn/1`, `ARTEX-worker/1.0`, `artex-agent`, `artex-judge-r121`, `azure-toolkit/1.0` and all others in `indicators.md` section 2 | No code in any of the four examined checkouts sets these strings. The model generates them at run time | **reported** (incident reports); confirmed absent from source |
| Account names with `ArtexProbe`, `artex-probe-*` file names, `zz` prefixes, Chinese-language labels in commands | Model choices, not framework constants. No prompt prescribes them | **reported** (GTIG, Huntress); confirmed absent from source |
| The specific CloudWatch search terms (`?password ?AKIA`, `"s3://"`, `".xlsx"`) | No skill or prompt in the examined checkouts prescribes cloud log searching; these are planner or model decisions | **reported** (Datadog); confirmed absent from source |
| The `webhook.site` C2 channel with 491 rotating URLs | No skill or prompt prescribes `webhook.site` as a C2 channel; this is a model or operator decision | **reported** (GTIG) |

### Mechanisms in the source that no report has shown on a victim

| Mechanism | Where in source | Why unreported |
| --- | --- | --- |
| The global egress proxy (`README.md`, settings) changing the source address of all target traffic | `README.md` (**read in source**) | No report names a case where it was used; it is optional |
| The `edr-bypass-re` skill's EDR hook survey and implant generation (ATT&CK: T1055, T1620, T1134.004, T1106, T1562.001, T1562.006) | `skills/edr-bypass-re/SKILL.md` (**read in source**) | The skill needs a Windows lab VM and tools the image does not include; no report shows it used in the wild |
| The `scopesentry` skill's MCP integration | `skills/scopesentry/SKILL.md` (**read in source**) | Requires a deployed ScopeSentry instance; no report shows it used |
| The `rea` skill's static analysis of binaries and mobile packages | `skills/rea/SKILL.md` (**read in source**) | Requires a read-only MCP server; no report shows it used |
| The `patch-diff` skill's vulnerability recovery from patches | `skills/patch-diff/SKILL.md` (**read in source**) | An offline analysis skill; no report shows it producing victim-visible traffic |
| The `codeaudit` skill's source-code auditing | `skills/codeaudit/SKILL.md` (**read in source**) | An offline analysis skill |
| `ARTEX_TARGET_USER_AGENT` overriding all proxied user agents | `egress/egress.go:72` (**read in source**) | No report shows it used; when set, it replaces the user agent on requests that have none |
| The `noa` context archive system | `records.md` section 3 (**read in source**) | Present in 10/12 checkouts; leaves files on the ARTEX host only |

---

## What slopMop's report can and cannot tie today

Checked against the data tables and parsers at the current commit.

**What slopMop ties today**, from the folder it reads:

- The intent number in a file path (`tasks/<task>/i<N>/`, `exp<E>-worker-i<N>`)
  to its intent, via `internal/intent/paths.json` and `internal/intent/intent.go`
  (**read in source**). `intent.Table.Classify` names the frameworks whose form the
  identifier has, ARTEX, Cairn or both, by the `forms` of `paths.json`; the timeline
  writes the form beside the intent and `intents.csv` in its column `form`. A form
  attributes nothing (**read in source**).
- Activity patterns in `internal/activity/activities.json`:
  `NetworkServiceDiscovery` matches `Nmap scan report for` in nmap output;
  `NucleiVulnerabilityScan` matches `nuclei` commands;
  `BbotPassiveRecon` and `BbotActiveScan` match bbot commands;
  `ApiEndpointHarvest` matches `harvest_static.py`, `spider_mpa.py` and
  `runtime_harvest.js` from the `api-recon` skill (**read in source**).
  Tool-name classification in `internal/tactic/tactics.json`: `ffuf` under
  `T1595.003` and `dalfox` under `T1595.002`, Reconnaissance, `hydra` and
  `medusa` under `T1110`, Credential Access, and `sqlmap` (Execution), `httpx`,
  `subfinder` and `katana` (Discovery) by their tactic alone. These classify a
  command by tool name and do not parse tool output (**read in source**).
- User-agent extraction via `internal/indicator/indicators.json`: the
  `UserAgent` indicator type reads a user agent after `-A` of `curl` or
  `--user-agent`, in a `User-Agent:` header and in a `"userAgent"` JSON
  field (`indicators.json:23-26`; **read in source**; added in commit
  `199b5b0`). This extracts product-token user agents (e.g.
  `artex-pentest/1.0`, `norma/0.4`) from scripts and tool output where they
  appear in one of those forms.
- The requests of a web-server log, the W3C extended format of IIS and the
  common and combined formats, via `internal/weblog` and `internal/trace`
  (`docs/03-Architecture.md` section 10; **read in source**):
  `WordlistScan`, `PathTraversalRequest`, `SqlInjectionRequest` and
  `ServiceProbe`, Nmap's service probe, in a request (section 11), and a known
  tool by the user agent it sends by default, `agents` of
  `internal/tooling/tools.json` (section 17). The user agent of a request whose
  client is shown is a `UserAgent` indicator, cut to 200 bytes. A log exposes
  nothing and names no target (section 13).
- Credential-file reads for `.aws/credentials`, `.azure/accessTokens.json`,
  `.azure/msal_token_cache`, `.kube/config`, `.git-credentials`, `.pgpass` via
  `activities.json` `CredentialFileRead`
  (**read in source**).
- SSH key exposure via `internal/exposure/exposures.json` (**read in source**).
- Key Vault operations (`KeyVaultSecretRead`, `KeyVaultKeyUnwrap`,
  `KeyVaultKeyEnumeration`) via `activities.json` (**read in source**).
- `AzureResourceEnumeration`, `RoleAssignment`, `GlobalAdministratorAssignment`,
  `AppRoleAssignment`, `AppCredentialAddition` and `TokenRequest` via
  `activities.json` (**read in source**).
- Base64-encoded commands via `internal/parse/decode.go` (**read in source**).

**What slopMop cannot tie today**:

- An intent identifier inside the text of a file (an email address, a username,
  an S3 object key, a user-agent string) is not read by the intent parser, which
  operates on file paths only (`internal/intent/intent.go:166`; **read in
  source**). The email `i3694canary@mailbox.example` is listed as a targeted
  email and an exposed username but is not connected to intent `i3694` of
  `tasks/<task>/i3694/` (`intent-identifiers.md` section 5).
- The `UserAgent` indicator type extracts product tokens from `-A`,
  `--user-agent`, `User-Agent:` headers and `userAgent` JSON fields
  (**read in source**, `internal/indicator/indicators.json`). It does not
  match a user agent that appears only as a string literal in code or in a
  log field not in one of those four forms. A web-server log is the one log
  whose user agents slopMop reads apart from those forms, and only for a
  client that a known tool's user agent or an activity shows
  (`docs/03-Architecture.md` section 10).
- The recording proxy's index format (`traffic/_index/index.sqlite`) is not
  parsed by `internal/parse/` or `internal/structured/formats.json` (**read in
  source**).
- The `tar.zst` task-archive format: no entry in `formats.json` (**read in
  source**).
- SQL injection payloads (`xp_cmdshell`, `sys_exec`): no pattern in
  `activities.json`. `SqlInjectionRequest` matches `WAITFOR DELAY` in a
  request of a web-server log, and no script (**read in source**).
- Cloud audit-log event names beyond those covered (e.g. `FilterLogEvents`,
  `SignUp`, `InitiateAuth`): slopMop has no reader of a cloud audit trail, by
  its design (`AGENTS.md`, rule 5), and `activities.json` names a few event
  names only (**read in source**; see `indicators.md` section 5).

## Not confirmed

| Claim | Why |
| --- | --- |
| Whether `ARTEX_TARGET_USER_AGENT` has been used in any reported incident | No report mentions it |
| Whether the global egress proxy has been observed changing the source address in any reported incident | No report names such a case |
| `ReconProbe/1.0` user agent attribution to ARTEX | Not found in either Wiz page read in full; see `indicators.md` |
| httpx default user agent at the specific version ARTEX pins | httpx imports `projectdiscovery/useragent` for randomised browser UAs in current source, but the exact version deployed was not confirmed from the ARTEX checkouts |
| bbot default user agent | Not confirmed from the bbot repository source |
| BaaRai norma WebFetch UA | BaaRai imports norma v0.4.14 as a module dependency; the WebFetch UA in that version is not visible in the checkout |

## Sources

| # | Source | Kind | Read in full |
| --- | --- | --- | --- |
| 1 | BaaRai/ARTEX at e9d4217 | Repository | Yes (read as data) |
| 2 | panda0x123/artex-ymh at 48adc7f | Repository | Yes (read as data) |
| 3 | icebergn2026/artex-ld at f89a374 | Repository | Yes (read as data) |
| 4 | bdg9412/artex-ko-plus at 556495c | Repository | Yes (read as data) |
| 5 | Exaforce, "Inside ARTEX: a technical teardown of an AI pentest tool" | Web page | Yes (converted to Markdown) |
| 6 | Microsoft, 21 Oct 2026, Storm-0940 | Web page | Yes |
| 7 | Datadog Security Labs, 9 Nov 2026 | Web page | Yes |
| 8 | Bitrise, 19 Nov 2026 (v1.7, 4 Dec) | Web page | Yes |
| 9 | Google GTIG/Mandiant, 30 Oct 2026 | Web page | Yes |
| 10 | eSentire TRU, 10 Dec 2026 | Web page | Yes |
| 11 | Huntress, 7 Dec 2026 | Web page | Yes |
| 12 | Microsoft, 25 Nov 2026 | Web page | Yes |
| 13 | Microsoft, 5 Nov 2026 | Web page | Yes |
| 14 | Wiz, 25 Nov 2026, intent IDs | Web page | Yes |
| 15 | Wiz, 23 Nov 2026 | Web page | Yes |
| 16 | Dragos, 19 Nov 2026 | Web page | Yes |
| 17 | slopMop internal tables | Code | Yes (grepped) |
| 18 | `docs/artex/records.md` | Document | Yes |
| 19 | `docs/research/artex/incidents.md` | Document | Yes |
| 20 | `docs/research/artex/indicators.md` | Document | Yes |
| 21 | `docs/research/artex/intent-identifiers.md` | Document | Yes |
| 22 | `docs/research/artex/tools.md` | Document | Yes |
| 23 | ffuf/ffuf, `pkg/runner/simple.go:204`, v2.3.0 tag | Repository (tool) | Partial (one file) |
| 24 | projectdiscovery/nuclei, `pkg/protocols/http/build_request.go:576`, main | Repository (tool) | Partial (one file) |
| 25 | projectdiscovery/katana, `pkg/utils/utils.go`, main | Repository (tool) | Partial (one file, via `cairn/tools.md`) |
| 26 | hahwul/dalfox, `internal/optimization/optimization.go`, branch v2 | Repository (tool) | Partial (one file, via `cairn/tools.md`) |
| 27 | projectdiscovery/httpx (current source) | Repository (tool) | Partial (import confirmed) |
| 28 | `docs/research/cairn/tools.md` | Document | Yes |
| 29 | `docs/research/artex/framework.md` | Document | Yes |
| 30 | `docs/03-Architecture.md`, sections 10, 11, 13 and 17 | Document | Yes |
