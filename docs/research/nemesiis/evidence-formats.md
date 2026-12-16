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

**slopMop coverage.** `formats.json` lists the extensions `.json`, `.xml`, `.html` as
structured formats (checked: `formats.json` has three entries, none for `.log`).
`roles.json` lists `.log` as an `output` extension, so it is read as plain text.
slopMop does not parse IIS W3C access logs as structured data: the `#Fields` header is
not interpreted, field positions are not decoded, and URL-encoded values in
`cs-uri-stem` and `cs-uri-query` are not URL-decoded before pattern matching. OffSeq
emphasises that HTTPERR logs are essential (12 of 19 attempts appeared only in HTTPERR
in their tests; read in source, OffSeq README); slopMop reads `.log` as plain text but
does not parse HTTPERR fields either.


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

**slopMop coverage.** `parse.Decoded` reads base64, encoded PowerShell commands, and
piped base64. It does not URL-decode (`net/url.QueryUnescape` or equivalent) query
strings or path segments. No file in `internal/parse` or `internal/structured` performs
URL decoding (checked: no match for `QueryUnescape`, `URLDecode`, or
`percent.*encod` in `internal/`).

**What is needed.** URL decoding of values extracted from IIS log fields before
indicator and activity matching.


## 3. Base64 and ViewState blobs in logged queries or bodies

**What they are.** Some NemesIIS post-exploitation payloads pass base64-encoded
commands in query parameters or POST bodies. Forged ViewState payloads are base64 of
.NET serialised objects.

**What they look like.**

- Base64 command: `c=d2hvYW1p` (decodes to `whoami`)
- ViewState: `__VIEWSTATE=/wEPDwUKLTEzNjQ2OTA4...` (base64 of a serialised
  `ObjectStateFormatter` blob)

**slopMop coverage.** `parse.Decoded` reads base64 from `FromBase64String`,
`b64decode`, piped `base64 -d`, and `-EncodedCommand`. The `Base64Blob` indicator type
in `indicators.json` matches base64 of 64+ characters. `exposure.Decoded` reads JWT
tokens and base64-encoded text.

slopMop reads base64 that appears in scripts and structured outputs as described in the
architecture (section 9). It does not decode ViewState blobs: ViewState is base64 of a
.NET binary-serialised object (`ObjectStateFormatter` / `LosFormatter`), not base64 of
text, so `parse.Decoded` drops it because nearly all of the decoded bytes are not
printable text.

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
event log is read as structured XML: the `CommandLine` data value is extracted and
searched for activities and indicators.

slopMop does not read the binary `.evtx` format. A `.evtx` file is detected as binary
by the encoding check (NUL in the first 4,096 bytes) and noted `binary`; its text is
not kept and no commands are extracted from it.

`command_fields` in `formats.json` includes `commandline` and
`processcommandline`, which match the `CommandLine` and `ProcessCommandLine` data
names in Windows Event XML. `parentcommandline` matches `ParentCommandLine`.

**What is needed.** An EVTX parser for the binary format, or a documented expectation
that the investigator exports to XML first.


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
pattern. This is fully covered.


## 8. Summary table

| Format / encoding | Example in this campaign | slopMop reads it now | File checked |
|---|---|---|---|
| IIS W3C access logs (`.log`) | `cs-uri-stem` with injected Unicode path | No (read as plain text, not parsed by field) | `formats.json`: no `.log` entry |
| URL-encoded path/query | `%E2%80%A8` in `cs-uri-stem` | No URL decoding | `internal/parse/`: no `QueryUnescape` |
| Base64 in scripts | `-EncodedCommand`, `FromBase64String`, piped `base64 -d` | Yes | `internal/parse/decode.go` |
| ViewState blobs (base64 of .NET serialised objects) | `__VIEWSTATE=/wEPDwUK...` | No (dropped: not printable text) | `internal/parse/decode.go` |
| .NET binary serialisation (`BinaryFormatter`, `ObjectStateFormatter`) | Gadget type names in deserialised ViewState | No | `formats.json`: no entry |
| Windows Event XML export | `<EventData><Data Name="CommandLine">...</Data></EventData>` | Yes (`.xml` is a structured format; `commandline` is a command field) | `formats.json` |
| Windows Event binary (`.evtx`) | Binary event log | No (detected as binary) | `formats.json`: no `.evtx` entry |
| `web.config` XML (`.config`) | `<machineKey validationKey="..." />` | Partially: suffixes `machinekey`, `validationkey`, `decryptionkey` match on plain-text lines; `.config` is not parsed as XML | `formats.json` (no `.config`); `exposures.json` (suffixes present) |
| PowerShell `-EncodedCommand` | `powershell.exe -EncodedCommand <base64>` | Yes | `internal/parse/decode.go` |
| Sysmon XML (`.xml`) | Process creation events with command lines | Yes (as XML with `commandline` command field) | `formats.json` |
| HTTPERR logs | Plain text, space-separated | No (read as plain text, not parsed by field) | `formats.json`: no entry |
| `appcmd` output | Plain text | Yes (read as plain text) | — |
| gzip-compressed payloads | PowerShell `GZipStream` | Yes (transform detected) | `internal/parse/ps.go` |

### Activities relevant to this campaign

| Activity | In `activities.json` | Standing |
|---|---|---|
| Web shell drop (`.aspx` file write to web root) | No pattern for `.aspx` file creation or web-shell content | `activities.json` holds no pattern for web-shell drop to a web root (checked: `grep -i 'aspx\|web.shell\|appcmd' activities.json` returns no match) |
| `appcmd` configuration read | No pattern for `appcmd` | `activities.json` holds no pattern for `appcmd` (checked) |
| IIS native module install | No pattern for `<add name="..." />` in `<modules>` | `activities.json` holds no pattern for IIS module installation (checked) |
| Machine-key read from registry | `RegistryQuery` activity matches `reg query` commands | `activities.json` has `RegistryQuery` (T1012) at line 493 (checked) |
| Machine-key read from config file | `CredentialFileRead` matches reads of cloud credential files but not `web.config` or `machine.config` | `activities.json` has `CredentialFileRead` (T1552.001) at line 710; its patterns match `.aws/credentials`, `.config/gcloud/`, `.azure/`, `.kube/config`, `.docker/config.json`, `.netrc`, `.git-credentials`, `.pgpass` — not `web.config` or `machine.config` (checked) |
| `findstr` for machineKey | No pattern for `findstr` in this context | `activities.json` holds no pattern matching `findstr` with `machineKey` arguments (checked) |
| `aspnet_regiis -pd` | No pattern | `activities.json` holds no pattern for `aspnet_regiis` (checked) |
| `certutil` download | `FileDownload` activity matches `certutil` with `-urlcache` or `-verifyctl` flags | `activities.json` has `FileDownload` (T1105) at line 258 (checked) |
| MSBuild code execution | `SignedBinaryProxyExecution` matches `msbuild.exe` with `.xml`, `.csproj`, etc. | `activities.json` has `SignedBinaryProxyExecution` (T1218, T1127) at line 384 (checked) |
| Scheduled task creation | `ScheduledTaskCreation` matches `schtasks /create` and PowerShell equivalents | `activities.json` has `ScheduledTaskCreation` (T1053.005) at line 420 (checked) |
| `RuntimeCompilation` | Matches `vbc.exe` or `csc.exe` with `-out:` or `-target:` flags | `activities.json` has `RuntimeCompilation` (T1027.004) at line 343 (checked) — but ASP.NET's internal compilation of injected code does not necessarily use those flags, so this may not match the compilation triggered by exploitation |

### MITRE ATT&CK technique coverage

`tactics.json` lists T1190 (Exploit Public-Facing Application) under `InitialAccess`.
T1505.003 (Web Shell) and T1505.004 (IIS Components) are not in `activities.json` as
activities with patterns (checked).


## Not confirmed

No claim in this file rests on a source that was not read. All slopMop coverage
statements are checked against the named files.


## Sources

Coverage of slopMop is stated as present-tense fact checked in the files named. Campaign
evidence formats are from the vendor reports cited in `vulnerability.md` and
`campaign.md` (Sophos, Huntress, eSentire, Infrawatch, CSA, Microsoft, OffSeq,
BLuef0x27 — all read in full).
