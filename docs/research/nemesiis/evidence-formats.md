# Evidence formats for the NemesIIS campaign

Each format and encoding that carries evidence of this campaign, what it looks like, and
whether slopMop reads it now. `trace-back.md` ties each artefact back to the action on
the attacker's side that caused it; open that document first. Checked against the slopMop
data tables and parsers on 2026-12-17. Vendor claims are verified against the primary
pages read in full (see sibling documents); slopMop coverage is stated as present-tense
fact checked in the files named.

## 1. IIS W3C access logs

**What they are.** Plain-text log files, one line per HTTP request, with a `#Fields`
header line that names the columns. Default location:
`%SystemRoot%\System32\LogFiles\W3SVC<site-id>\u_ex<YYMMDD>.log`. Fields are
space-separated.

**What they look like.**

```text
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
encoded payload (`internal/trace/trace.go:232-246`). Activities and the user agents of
known tools are found in those lines. A client one of whose requests shows either is read
for indicators, and the requests of every other client are read for none
(`trace.go:433-446`). A log exposes nothing, and its indicators feed neither the exposure
nor the targets (`docs/03-Architecture.md`, section 13).

The exploit request is read for the code it injects (`docs/03-Architecture.md`, section 10,
"The code a request injects"). `internal/injection/injections.json` gives the form
`NemesIIS`: a path where a quotation mark, a comma, a whole number and a closing bracket
stand before a line separator. The code is the statements after it, without the lines
that hold it in place (`injected-code.md`, section 1). `trace` writes the
target of such a request readable, a line separator as `; `, a curly quotation mark as
`"` and `+` as a space, and reads the line as a line of a script
(`internal/trace/injected.go`, `carry`). The request shows `CodeInjectionRequest`
(`activities.json:2060`, T1190), with the page under `Windows/WinSxS` as its subject
`file`, so its client and its user agent, `nemesiis-cve-2026-142748-poc` where the proof
of concept sent it, are indicators of the log. The commands the code starts are parsed as
those of a script: their tools join those of the log and are dated by the request, and
each code is listed once with the requests that carry it. The `/.../` segments of the path
are no `../` step, so `PathTraversalRequest` does not read them. No `agents` text of
`tools.json` names the user agent of the proof of concept as a known tool.

Huntress prints the features a logged path has and no whole line: the path begins `/:`, a
right curly quotation mark and `,1)`; a space is logged as `+`, as in `Shared+Sub+New`;
the wrapper ends `Sub+R(__ctrl)`, `#Const+P=1` and `#EndIf`; and `/.../` stands 7 or 8
times before `Windows/WinSxS/`, a folder that holds `aspnet_webadmin_b03f5f7f11d50a3a` and
`default.aspx` (reported, Huntress). The artifact `Windows.Detection.NemesIIS` matches the
same parts and reads the body between `Shared Sub New` and `End Sub` as the payload (read
in source, `Velocidex/velociraptor-docs` at `ca9e95f`, `NemesIIS.yaml` lines 252--263 and
1262--1270). The SANS Internet Storm Center prints the code of a request that starts a
command, which it takes from the header `X-Cmd`; `injected-code.md` records it with the
code the other publishers print, and which of the calls `injections.json` reads each of
them shows. The artifact's `CommandExec` rule names `Diagnostics.Process`,
`ProcessStartInfo`, `WScript.Shell` and `Interaction.Shell` (read in source,
`NemesIIS.yaml` line 522).

### The error log of HTTP.sys, HTTPERR

**What it is.** HTTP.sys handles some errors itself and does not pass them to an
application: an error response to a client, such as a 400 for a parse error, a connection
it timed out, and a request a worker process left behind when it ended (read in source,
`MicrosoftDocs/win32` at `bc82a65`, `desktop-src/Http/error-logging-in-the-http-server-api.md`
line 13 and `types-of-errors-logged-by-the-http-server-api.md` lines 21--23). It logs each
under `%SystemRoot%\System32\LogFiles\HTTPERR\`. OffSeq reports that 12 of 19 exploit
attempts in its tests stood only there (read in source, OffSeq README).

**What it looks like.** Each line is one error, its fields in a fixed order and one space
apart: date, time, client address, client port, server address, server port, protocol
version, verb, URL with its query after `?`, protocol status, site and reason phrase. A
field with no value is `-`, a space, a tab or a control character inside a field is `+`,
and the reason is never empty. A URL HTTP.sys has not parsed is copied as the client sent
it, and the field is cut at 4,096 bytes (read in source, `MicrosoftDocs/win32` at
`bc82a65`, `desktop-src/Http/format-of-the-http-server-api-error-logs.md` lines 13 and
20--33). That page says the log has no column headings and prints these lines:

```text
2002-07-05 19:51:59 127.0.0.1 2780 127.0.0.1 80 HTTP/1.1 GET /ThisIsMyUrl.htm 400 - Hostname
2002-07-05 20:06:01 172.31.77.6 64388 127.0.0.1 80 - - - - - Timer_MinBytesPerSecond
```

The Velociraptor artifact reads the fields of an HTTPERR log from its `#Fields` header
where it has one, by the names `cs-uri`, `c-port` and `s-reason`, and else by place, with
the queue after the reason and, on Server 2016 and later, the stream before the status
(read in source, `Velocidex/velociraptor-docs` at `ca9e95f`, `NemesIIS.yaml` lines
296--325). The log fixtures of OffSeq's checker open with `#Software: Microsoft HTTP API
2.0`, `#Version: 1.0`, a `#Date:` and a `#Fields:` line. The one named for Windows Server
2016 has thirteen fields, `date time c-ip c-port s-ip s-port cs-version cs-method cs-uri
sc-status s-siteid s-reason s-queuename`; the one named for Windows Server 2025 has
eighteen, with `streamid streamid_ex` before `sc-status` and `transport fault-code
extended-fault-code` after `s-queuename`. A request with `%u201c,1)%u2028` in its path
stands there as sent, with `400` and the reason `URL` (read in source,
`offseq/nemesiis-check` at `741792f`, `tests/hunter/fixtures/httperr_2016.log:1-5`,
`httperr_2025.log:1-6`). Microsoft's page and the two others differ on the headings and on
the fields after the reason, and each stands with its publisher.

The reason says what happened to the request (read in source,
`types-of-errors-logged-by-the-http-server-api.md` lines 35--66):

| Reason | What Microsoft says of it | slopMop reads the request as |
| --- | --- | --- |
| `BadRequest`, `URL`, `Header`, `Hostname`, `Verb`, `Number`, `Invalid_CR/LF`, `Forbidden`, `Precondition`, `LengthRequired` | A parse error, or an element that is missing or forbidden | refused |
| `URL_Length`, `FieldLength`, `RequestLength`, `EntityTooLarge` | A limit was exceeded | refused |
| `AppOffline`, `AppPoolTimer`, `AppShutdown`, `ConnLimit`, `Disabled`, `QueueFull`, `N/A`, `N/I`, `Version_N/S` | The service is unavailable, the transfer encoding or the version is not supported | refused |
| `Timer_AppPool`, `Timer_ConnectionIdle`, `Timer_EntityBody`, `Timer_HeaderWait` | The connection expired while the request waited in a queue, stood idle, or was still arriving | refused |
| `Connection_Abandoned_By_AppPool` | A worker process crashed, or orphaned a pending request by closing its handle | read by the server |
| `Connection_Dropped` | IIS did not return its logging data in time; the client may have received the response | read by the server |
| `Timer_MinBytesPerSecond`, `Timer_Response`, `Internal` | A response was sent too slowly; reserved; an internal server error | not known, so no refusal |

The artifact grades `Connection_Abandoned_By_AppPool`, `Connection_Abandoned_By_ReqQueue`,
`AppOffline`, `AppPoolTimer`, `AppShutdown` and `Disabled` as reasons "where the request
was handed to the application pool" (read in source, `NemesIIS.yaml` lines 326--329).
Microsoft says of the last four that the service was unavailable, so slopMop reads a
request with one of them as refused; both readings stand with their publishers.

**slopMop coverage.** `internal/weblog` reads the error log (`docs/03-Architecture.md`,
section 10): by the names of a `#Fields:` directive, `cs-uri` as the target and `s-reason`
as the reason, and with no directive by the place of twelve, thirteen or fourteen fields
(`internal/weblog/httperr.go`, `internal/weblog/w3c.go`); the eighteen fields of Windows
Server 2025 are read by their names. A request is written with its
reason after its status, as `400:URL`. `internal/weblog/reasons.json` lists the reasons
of the table above that are a refusal.

- A request HTTP.sys refused that carries injected code shows `RefusedInjectionRequest`
  (`activities.json:2073`, T1190) and no other activity. Its opening is read as the client
  sent it, the line break as `%E2%80%A8`, `%u2028` or `%0A`. Its code is read and listed, and
  counted as refused with its reason; its commands are no tools of the log, date no tactic
  and are tied to no file (`internal/trace/injected.go`, `carry` and `readLog`).
- Code that HTTP.sys refused each time, and that no file holds, is a finding with no
  tactic, of low severity: the commands it lists are what was asked for.
- A request with any other reason, as one a worker process abandoned, is read as a request
  of the access log is: its code is written readable and its commands are those of the log.
- Any other request of the error log is a line of the log as any request is. No activity
  that names a bare status reads it, so a traversal HTTP.sys refused is no
  `PathTraversalRequest`.

## 2. URL-encoded and double-encoded query strings

**What they are.** Values in IIS log fields `cs-uri-query` and `cs-uri-stem` are
percent-encoded by IIS when they contain reserved or non-ASCII characters. Attackers may
double-encode to bypass WAF rules.

**What they look like.**

```text
cs-uri-stem: /app/%E2%80%A8%22inject.aspx
cs-uri-query: p=1&c=whoami
```

After one round of URL decoding, the Unicode line separator and quotation mark appear.

**slopMop coverage.** `internal/weblog` decodes the percent-escapes of the path and of
the query of a request once; an escape that is not two hexadecimal digits stands as
written. In the query `+` reads as a space and `%2B` as `+`; in the path `+` stands
(`internal/weblog/weblog.go:228-244,315-326`). In a W3C log `+` reads as a space in
`cs-username`, `cs(User-Agent)` and `cs(Referer)` (`internal/weblog/w3c.go:94-110`). In
the path of a request that injects code, `+` reads as a space, and so do `%20` and each
encoded form of a quotation mark and a line separator that `injections.json` lists, among
them `%u201C`, `%u2028` and `%22` (`internal/injection/injection.go`, `Readable`). A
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

A web-server log is not read for an encoded payload (`internal/trace/trace.go:232-246`):
a Base64 value in the query of a logged request, such as `c=d2hvYW1p`, stands as written.
The one exception is a command that injected code starts: it is decoded as a command of a
script is, and what it holds joins the commands of the code
(`internal/trace/injected.go`, `started`).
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

slopMop does not read the binary `.evtx` format. A `.evtx` file is read as a binary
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

```text
(?i)<add\s+key=["'][^"']*(?:password|passwd|pwd|secret|token|api[-_ ]?key|
access[-_ ]?key|account[-_ ]?key)[^"']*["']\s+value=["'](?P<value>[^"']+)["']
```

This pattern matches `<add key="ClientSecret" value="..." />` but does not match
`<machineKey validationKey="..." />` because the `machineKey` element uses attributes
directly, not `<add>` with a `key` attribute.

The suffix `machinekey` in the API-key kind matches a field name ending in `machinekey`,
so a line `machineKey: AABBCCDD...` or `machineKey = AABBCCDD...` is found. But the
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

```text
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
(`internal/trace/trace.go:232-246`). An `-EncodedCommand` that injected code hands to
PowerShell is decoded, and the commands it holds are listed with those of the code and
join the tools of the log (`internal/trace/injected.go`, `started`).

## 8. Compiled pages under `Temporary ASP.NET Files`

**What they are.** ASP.NET compiles a page the first time it is asked for and keeps what the
compilation made under `Temporary ASP.NET Files`, in a folder for each application. A request
that injects code has the server compile a page whose path is the path of the request, so the
files of that compilation hold the injected code (reported, Huntress; read in source,
`Velocidex/velociraptor-docs` at `ca9e95f`, `NemesIIS.yaml` lines 434--437 and 553--677).
Huntress names the generated `.vb` source and the assembly `App_Web_*.dll`, and reports that
the generated file is deleted after the compilation, which Sysmon event 23 records (reported,
Huntress). The artifact reads `.vb`, `.dll`, `.cmdline`, `.rsp`, `.out`, `.err` and
`.compiled` files there (read in source, `NemesIIS.yaml` line 382).

**What they look like.** Each form is fixed by the .NET Framework's own source
(`microsoft/referencesource` at `ec9fa9a`; read in source).

| File | Holds the path | Where in the source |
| --- | --- | --- |
| Generated source, `App_Web_<page>.<hash>.<token>.<n>.vb` | In a line pragma, `#ExternalSource("<path>",<line>)`, written without escaping | `System/compmod/microsoft/visualbasic/VBCodeProvider.cs:1694-1701`; the name in `System.Web/Compilation/AssemblyBuilder.cs:408-417` |
| Preservation file, `<page>.<hash>.compiled` | As the attribute `virtualPath` of the element `preserve`, and as the `name` of each `filedep`; the attribute `assembly` names the assembly | `System.Web/Compilation/PreservationFileWriter.cs:45-53,96-100`, `BuildResult.cs:578`, `BuildResultCache.cs:387` |
| Assembly, `App_Web_<page>.<hash>.<token>.dll` | As a user string, UTF-16: the constructor of the page sets `AppRelativeVirtualPath` to the path | `System.Web/Compilation/TemplateControlCodeDomTreeGenerator.cs:62-75`; the name, made from the path of the page and a random token, in `BuildManager.cs:46-49,1699-1702` |

The rule `EXPL_NemesIIS_CVE_2026_142748_VB_Injection_Dec26`, which the artifact carries,
matches the assembly by that user string: a curly or full-width quotation mark, `,`, up to
six characters, `)` and a line or paragraph separator, as UTF-16 (read in source,
`NemesIIS.yaml` lines 630--659). The artifact reads a preservation file for a path that
holds `Shared Sub New`, `R(__ctrl)`, a curly quotation mark or a line separator, raw or as
the entity `&#x2028;` (read in source, `NemesIIS.yaml` lines 434--437).

**slopMop coverage.** A file that is no log and no script is read for the code it holds
(`docs/03-Architecture.md`, section 10, "The code a request injects").

- The generated source is text: the line that holds the code is read with the code
  readable, and keeps its number (`internal/trace/injected.go`, `hold`).
- `formats.json` lists `.compiled` as XML, so a preservation file is read by its values,
  with its entities decoded.
- The assembly is a binary, and its text is not kept. `inventory` reads from a binary of
  4 MiB or less the UTF-16 strings that hold `)` and a line separator, a user string of an
  assembly by its length (`internal/inventory/strings.go`), and `trace` reads the code from
  them. What else the assembly holds of the code is set out in `injected-code.md`,
  section 5.
- The generated source holds a backslash where the request holds a slash. `injection`
  reads each slash of code as that backslash, so the code of a request and the code of the
  source read the same.
- The commands the code starts join the tools of the file, at the time of the file, and the
  requests of the logs that carry the same code are tied to the file: `asked`, `asked_from`,
  `asked_to` and `requests` of its row in `trace.json`. The code is one row of the findings,
  with the log and each such file among its `files`.
- `.cmdline`, `.out` and `.err` files are read as the text they are; no table reads the
  command line of a compiler from one.
- slopMop reads no time from a file but the time of the file, so a compilation is dated by
  the files it left and by the requests tied to them, and by no record of a sensor.

## 9. Summary table

| Format / encoding | Example in this campaign | slopMop reads it now | File checked |
| --- | --- | --- | --- |
| IIS W3C access logs (`.log`) | `cs-uri-stem` with injected Unicode path | Yes, by their requests: the fields `#Fields:` names, path and query decoded once; `sc-bytes`, `time-taken` and the other fields not read. The code a request injects is read, with the commands it starts | `internal/weblog/w3c.go`, `internal/trace/trace.go`, `internal/trace/injected.go`, `internal/injection/injections.json` |
| Generated source, preservation file and assembly of a compiled page | `#ExternalSource("<path>",1)`, `virtualPath="<path>"`, a user string of `App_Web_*.dll` | Yes: the code the path holds, with the commands it starts, tied to the requests that carry the same code | `internal/trace/injected.go`, `internal/inventory/strings.go`, `formats.json` |
| URL-encoded path/query | `%E2%80%A8` in `cs-uri-stem` | In a web-server log, yes, decoded once; in the path of a request that injects code, `+`, `%20`, `%22` and the `%u` forms too; in any other file, no | `internal/weblog/weblog.go`, `internal/injection/injection.go`; `internal/parse/`: no `QueryUnescape` |
| Base64 in scripts | `-EncodedCommand`, `FromBase64String`, piped `base64 -d` | Yes | `internal/parse/decode.go` |
| ViewState blobs (base64 of .NET serialised objects) | `__VIEWSTATE=/wEPDwUK...` | No (dropped: not printable text; a web-server log is read for no encoded payload, and a request holds no body) | `internal/parse/decode.go`, `internal/trace/trace.go`, `internal/weblog/weblog.go` |
| .NET binary serialisation (`BinaryFormatter`, `ObjectStateFormatter`) | Gadget type names in deserialised ViewState | No | `formats.json`: no entry |
| Windows Event XML export | `<EventData><Data Name="CommandLine">...</Data></EventData>` | Its text values, yes; the `CommandLine` data value is text, not a command, since the name stands in the `Name` attribute | `formats.json`, `internal/structured/xml.go` |
| Windows Event binary (`.evtx`) | Binary event log | No (read as a binary) | `formats.json`: no `.evtx` entry |
| `web.config` XML (`.config`) | `<machineKey validationKey="..." />` | Partially: suffixes `machinekey`, `validationkey`, `decryptionkey` match on plain-text lines; `.config` is not parsed as XML | `formats.json` (no `.config`); `exposures.json` (suffixes present) |
| PowerShell `-EncodedCommand` | `powershell.exe -EncodedCommand <base64>` | Yes; in a web-server log, where injected code hands it to PowerShell | `internal/parse/decode.go`, `internal/trace/injected.go` |
| Sysmon XML (`.xml`) | Process creation events with command lines | Its text values, yes; a command only under an element or an attribute whose name is a command field, which the `Data Name="CommandLine"` form is not | `formats.json`, `internal/structured/xml.go` |
| HTTPERR logs | `2026-12-09 14:20:58 203.0.113.77 52011 192.0.2.20 443 HTTP/1.1 GET /:... 400 - URL` | Yes, by their requests: with a `#Fields:` directive or with none; the reason is read, and a request HTTP.sys refused is an attempt whose code started nothing | `internal/weblog/httperr.go`, `internal/weblog/w3c.go`, `internal/weblog/reasons.json` |
| `appcmd` output | Plain text | Yes (read as plain text) | — |
| gzip-compressed payloads | PowerShell `GZipStream` | Yes (the transform is named) | `internal/parse/ps.go` |

### Activities relevant to this campaign

| Activity | In `activities.json` | Standing |
| --- | --- | --- |
| Exploit request | `CodeInjectionRequest` (T1190) reads a request whose target, written readable, holds the opening of an injection or a constructor after a line break | `activities.json` has `CodeInjectionRequest` at line 2057 (checked) |
| Command that injected code starts | The command is parsed as a command of a script: its tools are those of the log, and the activity it is shows on the line of the request | `docs/03-Architecture.md` section 10: `whoami` in injected code is a tool of the log, dated by the request, `reg query` shows `RegistryQuery` and `certutil -urlcache` `FileDownload` (checked in the fixture `nemesiis`) |
| Web shell drop (`.aspx` file write to web root) | `WebShellUpload`, `WebShellCommand` and `WebShellPolyglot` (T1505.003) read PHP: `move_uploaded_file`, `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER['HTTP_...']`, `<?php` | `activities.json` has them at lines 1915, 1929 and 1945; no pattern reads an `.aspx` web shell, such as `eval(Request.Item[...])`, or a command that writes one to a web root (checked: no pattern holds `aspx` or `Request.Item`) |
| Command handed to a web shell in a logged request | A command a parameter carries shows the activity it is, as in a script | `docs/03-Architecture.md` section 11: `reg query` in a query shows `RegistryQuery`, and `certutil -urlcache` `FileDownload`; a command of `tactics.json` named in the query of a request, such as `whoami`, is no tool of the log (checked) |
| `appcmd` configuration read | `MachineKeyRead` (T1552.001, T1552.002) reads `appcmd` handed `machineKey` | `activities.json` has `MachineKeyRead` at line 729; `appcmd list vdir` shows nothing (checked) |
| IIS native module install | No pattern for `<add name="..." />` in `<modules>` | `activities.json` holds no pattern for IIS module installation (checked) |
| Machine-key read from registry | `RegistryQuery` matches `reg query` commands, and `MachineKeyRead` a `reg query` of a key that holds `AutoGenKey` | `activities.json` has `RegistryQuery` (T1012) at line 496 and `MachineKeyRead` at line 729 (checked) |
| Machine-key read from config file | `CredentialFileRead` matches reads of cloud credential files but not `web.config` or `machine.config`; `MachineKeyRead` matches a search of files for `machineKey`, `validationKey` or `decryptionKey` | `activities.json` has `CredentialFileRead` (T1552.001) at line 713; its patterns match `.aws/credentials`, `.config/gcloud/`, `.azure/`, `.kube/config`, `.docker/config.json`, `.netrc`, `.git-credentials`, `.pgpass` — not `web.config` or `machine.config` (checked) |
| `findstr` for machineKey | `MachineKeyRead` reads `findstr`, `find` or `Select-String` handed `machineKey`, `validationKey` or `decryptionKey` | `activities.json`, line 729 (checked) |
| `aspnet_regiis -pd` | `MachineKeyRead` reads `aspnet_regiis` with `-pd` or `-pdf` | `activities.json`, line 729 (checked) |
| Machine-key read in injected code | `MachineKeyRead` reads `MachineKeySection`, `ValidationKeyInternal`, `DecryptionKeyInternal` and `GetSection("system.web/machineKey")` | `activities.json`, line 729 (checked) |
| `certutil` download | `FileDownload` activity matches `certutil` with `-urlcache` or `-verifyctl` flags | `activities.json` has `FileDownload` (T1105) at line 261 (checked) |
| MSBuild code execution | `SignedBinaryProxyExecution` matches `msbuild.exe` with `.xml`, `.csproj`, etc. | `activities.json` has `SignedBinaryProxyExecution` (T1218, T1127) at line 387 (checked) |
| Scheduled task creation | `ScheduledTaskCreation` matches `schtasks /create` and PowerShell equivalents | `activities.json` has `ScheduledTaskCreation` (T1053.005) at line 424 (checked) |
| `RuntimeCompilation` | Matches `Add-Type` with `-TypeDefinition`, `-MemberDefinition`, `-Path` or `-LiteralPath`, `vbc`, `csc` or `jsc` with an `out:`, `target:` or `t:` option after `-` or `/`, and `CSharpCodeProvider`, `VBCodeProvider` and `CompileAssemblyFrom...` | `activities.json` has `RuntimeCompilation` (T1027.004) at line 347 (checked). The compilation a request causes runs no command of a script, so it shows no such activity: it is traced by the files it left, section 8 |

### MITRE ATT&CK technique coverage

`tactics.json` holds no T1190 (Exploit Public-Facing Application). `activities.json`
files `PathTraversalRequest` (line 2026), `SqlInjectionRequest` (line 2041) and
`CodeInjectionRequest` (line 2057) under `InitialAccess` with T1190; all three read the
requests of a web-server log, and the last reads the NemesIIS exploit request.
`tactics.json` holds Reconnaissance (`TA0043`), whose tools are scanners of the web under
T1595.002 and T1595.003, and `WordlistScan` (T1595.003, line 2012) reads one client
answered 404 at thirty paths or more within ten minutes of the clock. T1505.003 (Web Shell) is in `activities.json` with the three
web-shell activities of PHP above; T1505.004 (IIS Components) is not (checked).

## Not confirmed

No claim in this file rests on a source that was not read. All slopMop coverage
statements are checked against the named files.

- The directives an HTTPERR log opens with: Microsoft's page says the log has no column
  headings, and the artifact reads a `#Fields` header by the names `cs-uri`, `c-port` and
  `s-reason` and prints no whole header. The fixture `nemesiis` opens its error log as the
  fixture of OffSeq's checker named for Windows Server 2025 does. That fixture is a file of
  a checker's tests, and no page of Microsoft read here prints those headings.
- `Connection_Abandoned_By_ReqQueue`: the artifact names it beside
  `Connection_Abandoned_By_AppPool`, and Microsoft's page does not list it. slopMop reads
  it as no refusal, as any reason its table does not list.
- How HTTP.sys writes the URL of a whole exploit request it refuses: OffSeq's fixtures
  hold the opening of one, `%u201c,1)%u2028`, and no more of it. The fixture `nemesiis`
  writes the whole path so, as the client sent it, which is what Microsoft's page says of a
  URL that is not parsed.
- That the code of a request and the code of the page compiled from it read the same once
  each is made readable: inferred from the one path being written into the log, the
  generated source, the preservation file and the assembly. No captured pair of a logged
  request and its compiled page was read, and Huntress states that its rules for the
  generated source and the assembly await validation against captured artefacts
  (reported, Huntress).
- The line of a request that reads an output file back: Huntress reports that the file
  name stands in the path of a GET request and prints no such line (reported, Huntress).

## Sources

Coverage of slopMop is stated as present-tense fact checked in the files named. Campaign
evidence formats are from the vendor reports cited in `vulnerability.md` and
`campaign.md` (Sophos, Huntress, eSentire, Infrawatch, CSA, Microsoft, OffSeq,
BLuef0x27 — all read in full). The HTTPERR field `cs-uri`, the expressions that match an
exploit request and the rules that match a compiled page are from `NemesIIS.yaml` of
`Velocidex/velociraptor-docs` at `ca9e95f`, recorded in `velociraptor.md`. The forms of
the generated source, the preservation file and the assembly are from
`microsoft/referencesource` at `ec9fa9a`, the files and lines named in section 8, read as
data. The format of the HTTP.sys error log and its reason phrases are from
`MicrosoftDocs/win32` at `bc82a65`, `desktop-src/Http/error-logging-in-the-http-server-api.md`,
`format-of-the-http-server-api-error-logs.md` and
`types-of-errors-logged-by-the-http-server-api.md`, each read in full. The headings of an
error log as a server writes them are from the fixtures of `offseq/nemesiis-check` at
`741792f`, `tests/hunter/fixtures/httperr_2016.log` and `httperr_2025.log`. How injected
code is written, with its sources, is in `injected-code.md`.
