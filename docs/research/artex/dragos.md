# Dragos: AI supply-chain canary-token study and ARTEX

Findings from Dragos Inc. that bear on ARTEX. `trace-back.md` is the document to open
first. Drawn from HD Moore's canary-token study
(19 November 2026) and from the Cloud Security Alliance (CSA) research note that
synthesises the same study with the provider disclosures it triggered (23 November 2026).
Both pages were read in full. Two further Dragos blog posts on AI and OT ("AI in the
Breach: How an Adversary Leveraged AI to Target a Water Utility's OT" and "What AI
Actually Changes for OT Security") were read in full; neither names ARTEX, Cairn or
NemesIIS but are cited below for context on how AI-driven intrusions reach operational
technology.

---

## 1. Canary-token study — "Three breaches, endless leaks"

**Publisher:** Dragos Inc. (HD Moore, Chief Research Officer).
**Date:** 19 November 2026.
**URL:** `https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens`
**Standing:** reported (read in full).

### Method

Over a five-month period from July through November 2026, Dragos submitted approximately
two million prompts containing unique URLs and canary-token credentials (AWS keys, DNS
names, URLs, SSH credentials, git repository references) to widely used AI inference
services. Each credential was seeded in exactly one prompt, so any later use identifies
which prompt leaked. The AWS keys were real keys tied to empty accounts with full CloudTrail
logging. Every request that touched a token was traced back to the exact prompt, model,
router and privacy setting that carried it (reported, Dragos).

Dragos also built "something like traceroute for AI inference": an image URL embedded in
each request reveals every system that fetches it, and deliberately malformed requests
cause each hop to wrap the next hop's error in its own format, allowing Dragos to identify
the full path. Approximately 2,000 routes were traced; several hundred included an
unidentified system, and a handful sent the image to a company not on the advertised path
(reported, Dragos).

### Three AI provider compromises

Dragos found attackers actively copying prompt traffic from three separate AI hosting
providers. The earliest compromise dates to mid-July 2026; none of the three providers
knew about its breach until Dragos notified them (reported, Dragos).

In the largest incident, the attacker stole "a couple hundred" AWS keys. Each key had been
sent in exactly one request to one provider during a few short windows in late October, and
every request sent during those windows was stolen. Some stolen keys came from requests that
the provider rejected before a model ever ran, indicating the attacker was copying requests
at the provider's ingress, not deeper in the inference stack. In the other two breaches,
some of the stolen requests had been marked Zero Data Retention (ZDR) (reported, Dragos).

One adversary appears to have compromised two of these providers simultaneously. Secrets
sent to those two providers were used together, almost immediately, from a single rented
server (reported, Dragos).

### ARTEX use by the attacker

The attacker's tooling progressed over three weeks of observation:

| Phase | Tooling | CloudTrail user agent |
| --- | --- | --- |
| Initial | Script impersonating Chrome on Windows | Chrome-on-Windows UA |
| Second | Boto3 running inside OrbStack | Boto3 UA |
| Third | AWS CLI on Kali Linux | `aws-cli` UA identifying Kali |
| Fourth (from 1 November) | ARTEX, an LLM-driven penetration-testing framework | `artex-agent`, `artex-judge-r121` |

(reported, Dragos).

ARTEX "did very little" in Dragos's bait accounts: it made a handful of calls to confirm
that keys the attacker already held were still live. The observation does not show that
ARTEX performed the original credential theft; it shows that the attacker added ARTEX to
an existing credential-exploitation operation (reported, Dragos; CSA, 23 November 2026).

### Two previously unpublished ARTEX user-agent strings

Dragos publishes two user-agent strings associated with ARTEX that "don't appear in any
public indicator list that we could find" (reported, Dragos):

| User agent | Context | Evidence source |
| --- | --- | --- |
| `artex-agent` | Sent during ARTEX calls against stolen AWS keys | CloudTrail `userAgent` field |
| `artex-judge-r121` | Sent during ARTEX calls against stolen AWS keys | CloudTrail `userAgent` field |

Both strings carry the `artex-` prefix. The `r121` suffix in `artex-judge-r121` resembles
a run or revision number; Dragos does not elaborate (reported, Dragos).

Dragos observes: "The good news for defenders is that these tools tend to announce
themselves — both Kali and ARTEX showed up in the user agent that AWS records in
CloudTrail. The bad news is that this self-identification was only present in a small
fraction of traffic" (reported, Dragos).

### Attacker actions against stolen AWS keys

Once the attacker had Dragos's canary credentials, the sequence was (reported, Dragos):

1. **Credential validation:** tested each key to see whether it was live, in some cases
   within a few hours of the original prompt.
2. **Discovery:** listed S3 buckets, searched Secrets Manager and Parameter Store.
3. **Persistence and escalation:** tried enabling hosted models in AWS Bedrock, creating
   Bedrock API keys, and adding their own IAM users to maintain access.

In total, the bait keys were used for tens of thousands of AWS API calls (reported,
Dragos).

---

## 2. Cloud Security Alliance synthesis

**Publisher:** Cloud Security Alliance, AI Safety Initiative.
**Date:** 23 November 2026.
**URL:** `https://labs.cloudsecurityalliance.org/research/csa-research-note-inference-provider-prompt-theft-zdr-canary/`
**Standing:** reported (read in full).

CSA synthesises the Dragos study with the provider disclosure notices it triggered:

| Provider | What happened | Period | Source |
| --- | --- | --- | --- |
| Phala | Attacker chained a legacy internet-facing service with management interfaces that relied on loopback trust; gained control of a GPU inference server serving production traffic before full hardening; DeepSeek V4 Flash 0731 requests via OpenRouter should be treated as exposed | 21 Oct – 8 Nov 2026 | CSA citing Phala |
| Together AI | Stored prompt samples in a private Hugging Face repository; an AI coding agent committed a credential granting access; attacker downloaded samples and tested credentials, five of which were Dragos canaries; affected models include MiniMax M3, GLM-5.2, Kimi K2.6 | Primarily 4 Jul, 8 Jul, 14 Jul 2026 | CSA citing Together AI |
| Novita | Routing misconfiguration forwarded some MiniMax requests to MiniMax's official API rather than Novita-hosted infrastructure for more than five months; observed URL access but no use of AWS test keys | 28 May – 11 Nov 2026 | CSA citing Novita |

OpenRouter off-boarded three providers, removed 125 endpoints from ZDR eligibility and
committed to continuous technical testing (reported, CSA citing OpenRouter, 22 November
2026).

CSA recommends adding the ARTEX user-agent strings `artex-agent` and `artex-judge-r121`
to CloudTrail detections, and searching for unusual enumeration of secrets stores and
Bedrock configuration (reported, CSA).

---

## 3. Stage-by-stage chain: what the attacker did with stolen keys

| Stage | Observed behaviour | Exact artefact as published | Log or file it is found in | ATT&CK technique |
| --- | --- | --- | --- | --- |
| Credential theft | Attacker copies prompt traffic at the ingress of three AI providers; extracts AWS keys, URLs, passwords, SSH credentials and git repository references from prompts | Canary AWS keys, URLs, DNS names, passwords, git refs | Provider-side request logs (not available to the victim) | T1552 Unsecured Credentials |
| Credential validation | Tests each stolen AWS key; some within hours | `GetCallerIdentity` API call | CloudTrail | T1078.004 Valid Accounts: Cloud Accounts |
| Credential validation (ARTEX) | ARTEX rechecks whether keys are still live | UA `artex-agent`, UA `artex-judge-r121` | CloudTrail `userAgent` field | T1078.004 |
| Discovery | Lists S3 buckets; searches Secrets Manager and Parameter Store | `ListBuckets`, Secrets Manager and Parameter Store enumeration calls | CloudTrail | T1580 Cloud Infrastructure Discovery |
| Persistence | Attempts to enable Bedrock models, create Bedrock API keys, add IAM users | `CreateAccessKey`, `CreateUser`, Bedrock `InvokeModel` and configuration calls | CloudTrail | T1098 Account Manipulation |
| Credential theft (marketplace) | Resellers list models at lowest price, enable request logging, harvest prompts | Prompt text with embedded secrets visible in seller logs | Marketplace seller logs (not available to the victim) | T1552 |
| Credential exploitation (marketplace) | Individual sellers attempt SSH root login, open secret URLs in desktop browsers, test AWS keys | SSH login attempts; HTTP requests to canary URLs | SSH auth log; web-server access log on canary host | T1078, T1110 |
| Privacy violation | Chinese AI lab scrapes secret URLs from more than half of prompts, including two-thirds of ZDR-flagged requests, 2–3 days after inference | HTTP requests from lab scraper infrastructure; git clone attempts | Web-server access log and git-daemon log on canary host | — |

---

## 4. How the Dragos findings bear on intent identifiers

The Dragos study does not publish intent identifiers in account names, email addresses or
object names as `intent-identifiers.md` records for other cases. The two ARTEX user agents
(`artex-agent` and `artex-judge-r121`) carry the `artex-` prefix, consistent with the
pattern of model-generated user agents that carry an ARTEX label (see `indicators.md`
section 2). The `r121` suffix does not match the `i<N>` intent-identifier shape; it may be
a run number, a model-revision tag or a model-generated label. Neither Dragos nor CSA
provides the intent number behind these calls.

The Dragos study does confirm the observation from `intent-identifiers.md` that the model
reuses context-available naming tokens: the user agents it generated carried the `artex`
prefix without being instructed to do so (inferred; Dragos does not say whether the agent
was or was not instructed to set a user agent).

---

## 5. Dragos on AI and operational technology

Two further Dragos blog posts provide context on how AI-driven intrusions reach OT
environments. Neither names ARTEX, Cairn or NemesIIS.

### "AI in the Breach" (AI-assisted ICS attack on a water utility)

**URL:** `https://www.dragos.com/blog/ai-assisted-ics-attack-water-utility`
**Standing:** reported (read in full).

Dragos assisted Gambit Security in analysing an intrusion against a Mexican municipal water
and drainage utility (December 2025 – February 2026). The adversary used Claude and GPT
models directly (not an agentic offensive framework). Claude identified a vNode industrial
gateway and SCADA/IIoT management platform, assessed it as strategically significant, and
attempted a credential spray against it. The spray failed and Dragos observed no breach of
the OT environment (reported, Dragos).

This case demonstrates that an AI model, given access to an enterprise IT network, can
autonomously identify OT-adjacent infrastructure and attempt to cross the IT-OT boundary
without prior OT-specific instructions (reported, Dragos).

### "What AI Actually Changes for OT Security"

**URL:** `https://www.dragos.com/blog/ai-ot-threat-landscape`
**Standing:** reported (read in full).

Dragos observes three patterns: (1) AI lowers the barrier and points ordinary IT
adversaries toward OT; (2) AI-assisted vulnerability discovery at scale produces dozens of
strong zero-days across major OEMs; (3) the roughly 90 percent of OT environments with no
visibility or monitoring face increased risk as AI compresses the time between compromise
and OT targeting (reported, Dragos).

---

## 6. What slopMop's tables read and do not read

Checked against the data tables at the current commit.

### What slopMop reads that the Dragos study describes

| Observed artefact | slopMop coverage | File checked |
| --- | --- | --- |
| `GetCallerIdentity` as a CloudTrail event name | `AccountEnumeration` (`T1087`) matches `getcalleridentity` after `eventName` | `activities.json` |
| `aws s3api list-buckets` CLI command | Pattern in `CloudInfrastructureDiscovery` matches `s3api list-buckets` | `activities.json` |
| `aws sts get-caller-identity` CLI command | `CloudAccountEnumeration` (`T1087.004`) matches it | `activities.json` |
| Azure Key Vault secret reads | `KeyVaultSecretRead` activity (T1555.006) | `activities.json` |
| SSH login attempts as evidence | `ssh`, `sshpass` commands in `tactics.json` | `tactics.json` |
| AWS credential file reads (`.aws/credentials`) | `CredentialFileRead` activity (T1552.001) | `activities.json` |
| ARTEX intent identifiers in file paths | `paths.json` rules match `i<N>` patterns | `paths.json` |
| Base64-encoded commands | `parse.Decoded` reads base64 | `internal/parse/decode.go` |

### What slopMop does not read that the Dragos study describes

| Observed artefact | Gap | File checked |
| --- | --- | --- |
| ARTEX user agents `artex-agent` and `artex-judge-r121` as indicators | `indicators.json` holds no ARTEX-specific user-agent patterns. Its type `UserAgent` takes a product followed by `/` and a version, which neither value has; only in a web-server log is the user agent of a request whose client is shown an indicator as it stands, cut to 200 bytes | `indicators.json`, `internal/trace/trace.go` |
| CloudTrail records as records | slopMop has no reader of a cloud audit trail, by its design (`AGENTS.md`, rule 5); a web-server log is the one exception. `formats.json` reads a `.json`, `.jsonl` or `.ndjson` file as JSON, each string value a text value, so the values of a CloudTrail record are searched for activities and indicators; it names no field of CloudTrail, and none of `eventName`, `userAgent` or `sourceIPAddress` is a command field | `formats.json` |
| AWS Secrets Manager enumeration (`secretsmanager:ListSecrets`, `secretsmanager:GetSecretValue`) | `activities.json` holds no pattern for Secrets Manager API calls or CLI commands | `activities.json` |
| AWS SSM Parameter Store enumeration (`ssm:GetParameter`, `ssm:GetParameters`, `ssm:DescribeParameters`) beyond inventory commands | `activities.json` matches `ssm list-inventory`, `ssm get-inventory`, `ssm describe-instance-information` but not `ssm get-parameter` or `ssm get-parameters` | `activities.json` |
| AWS Bedrock model enablement and API-key creation (`bedrock:InvokeModel`, `bedrock:CreateProvisionedModelThroughput`) | `activities.json` holds no Bedrock-specific pattern | `activities.json` |
| AWS IAM user and access-key creation (`iam:CreateUser`, `iam:CreateAccessKey`) as persistence | `activities.json` holds no pattern for IAM user or access-key creation | `activities.json` |
| The `userAgent` value of a CloudTrail record | `indicators.json` declares the type `UserAgent`, and one of its patterns takes a product and a version after `"userAgent":` on one line (`indicators.json:25`). A `.json` file that is well formed is read by its text values, each on a line of its own, so the name of the field and its value stand apart and that pattern does not match there (`internal/structured/json.go:48-57`); the value is read as text and is no `UserAgent` indicator | `formats.json`, `indicators.json` |

---

## Not confirmed

| Claim | Why not confirmed |
| --- | --- |
| Whether `artex-judge-r121` is a model-generated user agent or compiled into an ARTEX fork | Dragos does not elaborate on the origin of the `r121` suffix |
| Whether the ARTEX instance used in this incident carried intent identifiers in its calls | Dragos does not publish intent numbers |
| The identity of the three compromised providers beyond Phala | Dragos and CSA do not name all three; Together AI's incident involved stored samples rather than live prompt interception |
| Whether the attacker's ARTEX instance used the same Bedrock enumeration and IAM-creation calls or only `GetCallerIdentity` | Dragos says ARTEX "made a handful of calls to confirm that keys the attacker already held were still live"; the broader enumeration may have been the earlier non-ARTEX tooling |
| Lauren Proehl companion post ("I leaked credentials on purpose for four months") | Referenced at the end of the Dragos post; not found on `www.dragos.com` by search; not read |

---

## Sources

| # | Publisher | Date | URL | Read in full |
| --- | --- | --- | --- | --- |
| 1 | Dragos Inc. (HD Moore) | 19 Nov 2026 | `https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens` | Yes |
| 2 | Cloud Security Alliance, AI Safety Initiative | 23 Nov 2026 | `https://labs.cloudsecurityalliance.org/research/csa-research-note-inference-provider-prompt-theft-zdr-canary/` | Yes |
| 3 | Dragos Inc. | undated (Nov 2026) | `https://www.dragos.com/blog/ai-assisted-ics-attack-water-utility` | Yes |
| 4 | Dragos Inc. | undated (Nov 2026) | `https://www.dragos.com/blog/ai-ot-threat-landscape` | Yes |
| 5 | slopMop | -- | `internal/activity/activities.json`, `internal/indicator/indicators.json`, `internal/structured/formats.json`, `internal/structured/json.go`, `internal/tooling/tools.json`, `internal/intent/paths.json` | Read in source |
