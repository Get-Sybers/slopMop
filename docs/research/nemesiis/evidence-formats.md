# Evidence formats for the NemesIIS campaign

Each format and encoding that carries evidence of this campaign, what it looks like, and
whether slopMop reads it now. `trace-back.md` ties each artefact back to the action on
the attacker's side that caused it; open that document first. Checked against the slopMop
data tables and parsers on 2026-12-16. Vendor claims are verified against the primary
pages read in full (see sibling documents); slopMop coverage is stated as present-tense
fact checked in the files named.


## 1. IIS W3C access logs

**What they are.** Plain-text log files, one line per HTTP request, with a `#Fields`
header line that names the columns. Default location:
`%SystemRoot%\System32\LogFiles\W3SVC<site-id>\u_ex<YYMMDD>.log`. Fields are
space-separated.

**What they look like.**

```
#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-09 09:01:15
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-09 09:01:15 10.0.0.5 GET /path%E2%80%A8inject.aspx - 80 - 203.0.113.42 nemesiis-cve-2026-142748-poc - 500 0 0 1247
```

The `cs-uri-stem` field carries the injected path with Unicode line separators (U+2028)
encoded as UTF-8. IIS logs the field decoded, so the U+2028 appears as the character
itself (reported, HoneyLabs), which can break naive line-by-line parsers.

**slopMop coverage.** `internal/weblog` reads the requests of an IIS W3C extended log
(`docs/03-Architecture.md`, section 10). A text is such a log when it opens with a run of
directive lines that holds a `#Fields:` directive naming `cs-method` or `cs-uri-stem`
(`internal/weblog/w3c.go:11-29`). Each line is read by the field names of the latest
`#Fields:` directive, wherever they stand, and is split at the space alone, so a U+2028
inside `cs-uri-stem` stays inside its field (`w3c.go:56-118`,
`internal/weblog/weblog.go:216-226`). `date`, `time`, `c-ip`, `cs-username`, `cs-method`,
`cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)` and `cs(Referer)` or
`cs(Referrer)` are read; `sc-bytes`, `time-taken`, `sc-substatus`, `sc-win32-status` and
every other field are not (`w3c.go:89-118`). The path and the query are percent-decoded
once, and a control, a line or paragraph separator and a format character are then written
back as percent-escapes of their bytes, so the U+2028 of an exploit path stands in the
request as `%E2%80%A8` and breaks no line (`weblog.go:228-284,315-321`).

`roles.json` lists `.log` as an `output` extension. `internal/trace` reads a file that is
no script and whose text `weblog` recognises by its requests alone, one line for each,
`time client method status target`, and not as free text, a structured report or for an
encoded payload (`internal/trace/trace.go:186-193`). Activities and the user agents of
known tools are found in those lines. A client one of whose requests shows either is read
for indicators, and the requests of every other client are read for none
(`trace.go:357-370`). No activity of `activities.json` and no `agents` text of
`tools.json` names the NemesIIS exploit request, its WinSxS carrier or the PoC user agent
`nemesiis-cve-2026-142748-poc`; the `/.../` segments of the exploit path are no `../`
step, so `PathTraversalRequest` does not read them. Such a request stands in the text of
the log, and its client and user agent are no indicator unless another request of the
same client shows something. A log exposes nothing, and its indicators feed neither the
exposure nor the targets (`docs/03-Architecture.md`, section 13).

OffSeq emphasises that HTTPERR logs are essential (12 of 19 attempts appeared only in
HTTPERR in their tests; read in source, OffSeq README). slopMop holds no reader made for
HTTPERR. `weblog` takes the target of a W3C request from `cs-uri-stem` and `cs-uri-query`
alone and reads no `s-reason`, while the Velociraptor artifact names the URI field of an
HTTPERR line `cs-uri`, which holds the query (read in source, `Velocidex/velociraptor-docs`
at `ca9e95f`, `NemesIIS.yaml` line 323). An HTTPERR request that `weblog` reads therefore
has no path and no reason code.


## 2. URL-encoded and double-encoded query strings

**What they are.** Values in IIS log fields `cs-uri-query` and `cs-uri-stem` are
percent-encoded by IIS when they contain reserved or non-ASCII characters. Attackers may
double-encode to bypass WAF rules.

**What they look like.**

```
cs-uri-stem: /app/%E2%80%A8%22inject.aspx
cs-uri-query: p=1&c=whoami
```

After one round of URL decoding, the Unicode line separator and quotation mark appear.

**slopMop coverage.** `internal/weblog` decodes the percent-escapes of the path and of
the query of a request once; an escape that is not two hexadecimal digits stands as
written. In the query `+` reads as a space and `%2B` as `+`; in the path `+` stands
(`internal/weblog/weblog.go:228-244,315-326`). In a W3C log `+` reads as a space in
`cs-username`, `cs(User-Agent)` and `cs(Referer)` (`internal/weblog/w3c.go:94-110`). A
value encoded twice is decoded once, so `%2522` stands as `%22`. Activities are matched on
the decoded request (`docs/03-Architecture.md`, sections 10 and 11). A percent-escape in
any other file is not decoded: `parse.Decoded` reads Base64 and encoded PowerShell, and no
file of `internal/parse` or `internal/structured` decodes a percent-escape (checked: no
match for `QueryUnescape`, `PathUnescape`, `URLDecode` or `percent` there).


## 3. Base64 and ViewState blobs in logged queries or bodies

**What they are.** Some NemesIIS post-exploitation payloads pass base64-encoded
commands in query parameters or POST bodies. Forged ViewState payloads are base64 of
.NET serialised objects.

**What they look like.**

- Base64 command: `c=d2hvYW1p` (decodes to `whoami`)
- ViewState: `__VIEWSTATE=/wEPDwUKLTEzNjQ2OTA4...` (base64 of a serialised
  `ObjectStateFormatter` blob)

**slopMop coverage.** `parse.Decoded` reads base64 from `FromBase64String`,
`b64decode`, `base64 -d` fed by `echo`, `printf` or a here-string, JavaScript `atob`, and
`-EncodedCommand` (`internal/parse/decode.go:23-33`). The `Base64Blob` indicator type
in `indicators.json` matches base64 of 64+ characters. `exposure.Decoded` reads JWT
tokens and base64-encoded text.

slopMop reads base64 that appears in scripts and structured outputs as described in the
architecture (section 9). It does not decode ViewState blobs: ViewState is base64 of a
.NET binary-serialised object (`ObjectStateFormatter` / `LosFormatter`), not base64 of
text, so `parse.Decoded` drops it because nearly all of the decoded bytes are not
printable text.

A web-server log is not read for an encoded payload (`internal/trace/trace.go:186-193`):
a Base64 value in the query of a logged request, such as `c=d2hvYW1p`, stands as written.
A request holds its time, client, user, method, path, query, status, user agent and
referer, and no body (`internal/weblog/weblog.go:33-45`), so a forged ViewState posted in
the body of a request is in nothing slopMop reads of the log.

**What is needed.** A ViewState decoder that reads the base64, identifies the .NET
serialisation format, and extracts the type names and string values from the serialised
object graph (the type names visible once decoded include gadget classes such as
`System.Web.UI.ObjectStateFormatter`, `TextFormattingRunProperties`, and
`TypeConfuseDelegate`).


## 4. .NET serialised gadget payloads

**What they are.** The forged ViewState contains a .NET serialised object graph
(`BinaryFormatter` or `ObjectStateFormatter`) with gadget types that execute code on
deserialisation. The type names are visible in the decoded binary.

**What they look like** (type names after decoding the base64 and reading the binary
format):

- `System.Data.DataSet`
- `System.Windows.Data.ObjectDataProvider`
- `Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties`
- `System.Security.Claims.ClaimsPrincipal`

These are the gadget chains generated by tools such as `ysoserial.net`.

**slopMop coverage.** slopMop does not read .NET binary serialisation formats.
`formats.json` lists JSON, XML, and HTML. No parser in `internal/parse` or
`internal/structured` handles `BinaryFormatter`, `ObjectStateFormatter`,
`LosFormatter`, or any .NET serialisation wire format (checked: no match for
`ViewState`, `ObjectStateFormatter`, `LosFormatter`, `BinaryFormatter`, or `ysoserial`
in `internal/`).


## 5. Windows Event XML / EVTX exports

**What they are.** Windows Event logs exported as `.evtx` (binary) or as XML
(via `wevtutil qe` or Event Viewer export). The XML form wraps each event in
`<Event xmlns="..."><System>...</System><EventData>...</EventData></Event>`.

**What they look like** (XML export of a process-creation event):

```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4688</EventID>
    <TimeCreated SystemTime="2026-12-09T09:02:17.1234567Z"/>
  </System>
  <EventData>
    <Data Name="NewProcessName">C:\Windows\System32\cmd.exe</Data>
    <Data Name="ParentProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data>
    <Data Name="CommandLine">cmd.exe /c whoami</Data>
  </EventData>
</Event>
```

**slopMop coverage.** `formats.json` lists `.xml` as a structured format. slopMop's XML
parser reads attribute values and character data as text values, so an XML-exported
event log is read as structured XML: the `CommandLine` data value is a text value, and is
searched for activities and indicators.

slopMop does not read the binary `.evtx` format. A `.evtx` file is detected as binary
by the encoding check (NUL in the first 4,096 bytes) and noted `binary`; its text is
not kept and no commands are extracted from it.

`command_fields` in `formats.json` includes `commandline`, `processcommandline` and
`parentcommandline`. A command field is matched against the name of an XML element or
attribute (`internal/structured/xml.go:28-35`), and Windows Event XML writes
`CommandLine` as the value of the `Name` attribute of a `Data` element, so the data value
is read as text and not as a command: its tools are not taken, and the activities its
text shows are found.

slopMop reads no event log by its design: it follows what a framework leaves behind and
reaches for no traditional artefact of a host, and a web-server log is the one exception
(`AGENTS.md`, rule 5).


## 6. `web.config` XML with `machineKey` attributes

**What it is.** The ASP.NET configuration file, in XML, with explicit machine keys.

**What it looks like:**

```xml
<configuration>
  <system.web>
    <machineKey
      validationKey="AABBCCDD..."
      decryptionKey="EEFF0011..."
      validation="SHA1"
      decryption="AES" />
  </system.web>
</configuration>
```

**slopMop coverage.** `exposures.json` lists `machinekey` as an API-key suffix
(`{"suffix": "machinekey", "form": "key"}`), along with `validationkey`,
`decryptionkey`, `encryptionkey`, and `signingkey`. A `web.config` file with extension
`.config` is not in `formats.json` (which lists `.json`, `.xml`, `.html`), but `.config`
files are XML. slopMop reads `.config` files as plain text (the extension is not in the
XML format's extension list), so the XML structure is not decoded.

However, the exposure patterns for API keys match field-name suffixes on plain-text
lines. The `<add key="..." value="..." />` pattern in `exposures.json` reads secrets
from XML `<add>` elements:

```
(?i)<add\s+key=["'][^"']*(?:password|passwd|pwd|secret|token|api[-_ ]?key|
access[-_ ]?key|account[-_ ]?key)[^"']*["']\s+value=["'](?P<value>[^"']+)["']
```

This pattern matches `<add key="ClientSecret" value="..." />` but does not match
`<machineKey validationKey="..." />` because the `machineKey` element uses attributes
directly, not `<add>` with a `key` attribute.

The suffix `machinekey` in the API-key kind matches a field name ending in `machinekey`,
so a line `machineKey: AABBCCDD...` or `machineKey = AABBCCDD...` is detected. But the
XML attribute form `validationKey="AABBCCDD..."` requires the suffix `validationkey`,
which is also listed, so a plain-text line containing `validationKey="AABBCCDD..."` is
matched by the suffix.

**Summary:** slopMop recognises `machinekey`, `validationkey`, and `decryptionkey` as
API-key field-name suffixes and extracts their values from plain-text lines. It does
not parse `.config` files as structured XML.


## 7. PowerShell encoded commands under `w3wp.exe`

**What they are.** PowerShell commands passed with the `-EncodedCommand` parameter,
where the value is base64 of UTF-16LE text.

**What they look like:**

```
powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA
```

(decodes to `whoami` in UTF-16LE)

**slopMop coverage.** `parse.Decoded` reads the argument of PowerShell
`-EncodedCommand` in any of its abbreviations, decodes the base64, converts from
UTF-16LE, and parses the result as PowerShell commands. The decoded commands join the
file's tools, and the text is searched for activities and indicators (architecture,
section 9). The `EncodedCommand` indicator type in `indicators.json` matches the
pattern. A web-server log is not read for an encoded payload: an `-EncodedCommand` in the
query of a logged request is read for activities as it stands and is not decoded
(`internal/trace/trace.go:186-193`).


## 8. Summary table

| Format / encoding | Example in this campaign | slopMop reads it now | File checked |
|---|---|---|---|
| IIS W3C access logs (`.log`) | `cs-uri-stem` with injected Unicode path | Yes, by their requests: the fields `#Fields:` names, path and query decoded once; `sc-bytes`, `time-taken` and the other fields not read | `internal/weblog/w3c.go`, `internal/trace/trace.go` |
| URL-encoded path/query | `%E2%80%A8` in `cs-uri-stem` | In a web-server log, yes, decoded once; in any other file, no | `internal/weblog/weblog.go`; `internal/parse/`: no `QueryUnescape` |
| Base64 in scripts | `-EncodedCommand`, `FromBase64String`, piped `base64 -d` | Yes | `internal/parse/decode.go` |
| ViewState blobs (base64 of .NET serialised objects) | `__VIEWSTATE=/wEPDwUK...` | No (dropped: not printable text; a web-server log is read for no encoded payload, and a request holds no body) | `internal/parse/decode.go`, `internal/trace/trace.go`, `internal/weblog/weblog.go` |
| .NET binary serialisation (`BinaryFormatter`, `ObjectStateFormatter`) | Gadget type names in deserialised ViewState | No | `formats.json`: no entry |
| Windows Event XML export | `<EventData><Data Name="CommandLine">...</Data></EventData>` | Its text values, yes; the `CommandLine` data value is text, not a command, since the name stands in the `Name` attribute | `formats.json`, `internal/structured/xml.go` |
| Windows Event binary (`.evtx`) | Binary event log | No (detected as binary) | `formats.json`: no `.evtx` entry |
| `web.config` XML (`.config`) | `<machineKey validationKey="..." />` | Partially: suffixes `machinekey`, `validationkey`, `decryptionkey` match on plain-text lines; `.config` is not parsed as XML | `formats.json` (no `.config`); `exposures.json` (suffixes present) |
| PowerShell `-EncodedCommand` | `powershell.exe -EncodedCommand <base64>` | Yes | `internal/parse/decode.go` |
| Sysmon XML (`.xml`) | Process creation events with command lines | Its text values, yes; a command only under an element or an attribute whose name is a command field, which the `Data Name="CommandLine"` form is not | `formats.json`, `internal/structured/xml.go` |
| HTTPERR logs | Plain text, space-separated | No reader made for them: `cs-uri` and `s-reason` are not read | `internal/weblog/w3c.go` |
| `appcmd` output | Plain text | Yes (read as plain text) | — |
| gzip-compressed payloads | PowerShell `GZipStream` | Yes (transform detected) | `internal/parse/ps.go` |

### Activities relevant to this campaign

| Activity | In `activities.json` | Standing |
|---|---|---|
| Web shell drop (`.aspx` file write to web root) | `WebShellUpload`, `WebShellCommand` and `WebShellPolyglot` (T1505.003) read PHP: `move_uploaded_file`, `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER['HTTP_...']`, `<?php` | `activities.json` has them at lines 1898, 1912 and 1928; no pattern reads an `.aspx` web shell, such as `eval(Request.Item[...])`, or a command that writes one to a web root (checked: no pattern holds `aspx` or `Request.Item`) |
| Command handed to a web shell in a logged request | A command a parameter carries shows the activity it is, as in a script | `docs/03-Architecture.md` section 11: `reg query` in a query shows `RegistryQuery`, and `certutil -urlcache` `FileDownload`; a command of `tactics.json` named in a request, such as `whoami`, is no tool of the log (checked) |
| `appcmd` configuration read | No pattern for `appcmd` | `activities.json` holds no pattern for `appcmd` (checked) |
| IIS native module install | No pattern for `<add name="..." />` in `<modules>` | `activities.json` holds no pattern for IIS module installation (checked) |
| Machine-key read from registry | `RegistryQuery` activity matches `reg query` commands | `activities.json` has `RegistryQuery` (T1012) at line 496 (checked) |
| Machine-key read from config file | `CredentialFileRead` matches reads of cloud credential files but not `web.config` or `machine.config` | `activities.json` has `CredentialFileRead` (T1552.001) at line 713; its patterns match `.aws/credentials`, `.config/gcloud/`, `.azure/`, `.kube/config`, `.docker/config.json`, `.netrc`, `.git-credentials`, `.pgpass` — not `web.config` or `machine.config` (checked) |
| `findstr` for machineKey | No pattern for `findstr` in this context | `activities.json` holds no pattern matching `findstr` with `machineKey` arguments (checked) |
| `aspnet_regiis -pd` | No pattern | `activities.json` holds no pattern for `aspnet_regiis` (checked) |
| `certutil` download | `FileDownload` activity matches `certutil` with `-urlcache` or `-verifyctl` flags | `activities.json` has `FileDownload` (T1105) at line 261 (checked) |
| MSBuild code execution | `SignedBinaryProxyExecution` matches `msbuild.exe` with `.xml`, `.csproj`, etc. | `activities.json` has `SignedBinaryProxyExecution` (T1218, T1127) at line 387 (checked) |
| Scheduled task creation | `ScheduledTaskCreation` matches `schtasks /create` and PowerShell equivalents | `activities.json` has `ScheduledTaskCreation` (T1053.005) at line 424 (checked) |
| `RuntimeCompilation` | Matches `Add-Type` with `-TypeDefinition`, `-MemberDefinition`, `-Path` or `-LiteralPath`, `vbc`, `csc` or `jsc` with an `out:`, `target:` or `t:` option after `-` or `/`, and `CSharpCodeProvider`, `VBCodeProvider` and `CompileAssemblyFrom...` | `activities.json` has `RuntimeCompilation` (T1027.004) at line 347 (checked) — but ASP.NET's internal compilation of injected code does not necessarily use those flags, so this may not match the compilation triggered by exploitation |

### MITRE ATT&CK technique coverage

`tactics.json` holds no T1190 (Exploit Public-Facing Application). `activities.json`
files `PathTraversalRequest` (line 2009) and `SqlInjectionRequest` (line 2024) under
`InitialAccess` with T1190; both read the requests of a web-server log, and neither reads
the NemesIIS exploit request. `tactics.json` holds Reconnaissance (`TA0043`), whose
tools are scanners of the web under T1595.002 and T1595.003, and `WordlistScan`
(T1595.003, line 1995) reads one client answered 404 at thirty paths or more within
ten minutes of the clock. T1505.003 (Web Shell) is in `activities.json` with the three
web-shell activities of PHP above; T1505.004 (IIS Components) is not (checked).


## Not confirmed

No claim in this file rests on a source that was not read. All slopMop coverage
statements are checked against the named files.

- Whether `weblog` recognises an HTTPERR file as a W3C log: it does where the file opens
  with a `#Fields:` directive naming `cs-method` or `cs-uri-stem`, and no source read
  prints the directive an HTTPERR log opens with.


## Sources

Coverage of slopMop is stated as present-tense fact checked in the files named. Campaign
evidence formats are from the vendor reports cited in `vulnerability.md` and
`campaign.md` (Sophos, Huntress, eSentire, Infrawatch, CSA, Microsoft, OffSeq,
BLuef0x27 — all read in full). The HTTPERR field `cs-uri` is from `NemesIIS.yaml` of
`Velocidex/velociraptor-docs` at `ca9e95f`, recorded in `velociraptor.md`.
