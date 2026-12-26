# Velociraptor NemesIIS artifacts

Two Velociraptor artifact exchange artifacts by Matt Green (`@mgreen27`) collect evidence
of the December 2026 IIS flaws from a Windows host. `trace-back.md` ties each artefact
back to the action on the attacker's side that caused it and uses the compromise levels
defined here as part of condition and strength; open that document first. Read from the
Velociraptor documentation repository (`Velocidex/velociraptor-docs`, commit `ca9e95f`),
files `content/exchange/artifacts/NemesIISExposure.yaml` (724 lines) and
`content/exchange/artifacts/NemesIIS.yaml` (2,459 lines). Both are `CLIENT` artifacts:
they run on the endpoint, not the server.

## Compromise levels

`Windows.Detection.NemesIIS` grades every host into one of five levels. The notebook cell
`CompromiseLevel` rolls the per-source evidence up to one row per host (read in source,
`NemesIIS.yaml` lines 873--1079).

| Level | Stage | Evidence (as the artifact states it) |
| --- | --- | --- |
| 1 | Attempted | Exploit requests in IIS logs only |
| 2 | Reached compiler | Payload compiled (CompiledPages, CodeGenYara), ASP.NET injected-code errors, a request naming a carrier this host has |
| 3 | Code executed | Command output files, USN output traces, `w3wp` / app pool processes, PowerShell as an app pool, commands or output read back through the exploit (IIS log, 200 / 500 / 888) |
| 4 | Hands-on | Output beyond canned recon or written over 10+ minutes, tooling, folder probing, app pool to SYSTEM, app pool PowerShell with download / key / encoded content, machine-key theft, file write, download or in-memory load through the exploit (IIS log, 200 / 500 / 888) |
| 5 | Active or persistent | Web shell on disk, new unsigned IIS module, persistence, live `w3wp` descendants or High live processes, C2 connections |

The artifact's reasoning for the boundary between levels 3 and 4: "canned recon (a PID,
`whoami`, `hostname`, `systeminfo`, `set /a`) is what scanners and PoCs run automatically:
it proves code ran, not that an operator was involved" (read in source, `NemesIIS.yaml`
lines 27--29).

Patch and reboot time is a hard boundary: "exploit requests after it cannot succeed. Only a
webshell, a stolen machineKey (forged ViewState still works after patching) or other
persistence matters after it" (read in source, `NemesIIS.yaml` lines 31--32).

## Sources of `Windows.Detection.NemesIIS`

### NemesIISLogs

**What it collects.** Exploit requests from IIS W3C access logs and HTTPERR logs, discovered
across all drives: `applicationHost.config`, the HTTP.sys `ErrorLoggingDir` registry value,
and a fixed-drive search. Log globs default to
`%SystemDrive%\inetpub\logs\LogFiles\*\*.log` and
`%SystemRoot%\System32\LogFiles\HTTPERR\*.log` (read in source, lines 229--231). Log fields
come from each file's `#Fields` header; custom field sets parse correctly (line 205).

**Fields read and returned.** The W3C field-to-column mapping (`W3CFieldGroups`, lines
296--321):

| IIS W3C field | Column | Purpose |
| --- | --- | --- |
| `date`, `time` | Date, Time | EventTime (combined into a timestamp) |
| `s-ip` | ServerIP | Server address |
| `cs-method` | Method | HTTP verb |
| `cs-uri-stem` / `cs-uri` | UriStem | Request path: carries the injection characters |
| `cs-uri-query` | UriQuery | Query string |
| `s-port` | Port | Server port |
| `cs-username` | Username | Authenticated user (usually `-`) |
| `c-ip` | ClientIP | Attacker IP |
| `cs(User-Agent)` | UserAgent | Request user agent |
| `cs(Referer)` | Referer | Referrer |
| `sc-status` | Status | HTTP status (not a reliable success indicator; line 76) |
| `sc-substatus` | SubStatus | IIS sub-status |
| `sc-win32-status` | Win32Status | Win32 status |
| `time-taken` | TimeTaken | Milliseconds (compile time for a payload that reached the compiler) |
| `sc-bytes` | ScBytes | Response size (how much output or key material was returned) |
| `cs-bytes` | CsBytes | Request size |
| `s-reason` | Reason | HTTPERR reason |
| `X-Forwarded-For` | XForwardedFor | Client IP behind a proxy |

HTTPERR logs are parsed with `HttpErrFieldRegex` (line 323--325); `HttpErrReason` holds the
HTTP.sys reason code. The `HttpErrReachedAppRegex` (line 327--329) says which HTTPERR reasons
mean the request reached the application pool:
`Connection_Abandoned_By_(AppPool|ReqQueue)|AppOffline|AppPoolTimer|AppShutdown|Disabled`.

**What counts as evidence.** Each line is classified by the indicator patterns it matches
(read in source, lines 252--291):

| Indicator | Pattern (regex default) | Confidence | Purpose |
| --- | --- | --- | --- |
| BreakoutPrefix | `\s/:[^\s,]{1,9},1\)` | High | Path starts with `/:"`,1)` breakout |
| VBConstructor | `Shared.{1,3}Sub.{1,3}New.*HttpContext\.Current\.Response` | High | Injected VB constructor |
| GuardRepair | `Sub.{1,3}R\(__ctrl\).{1,3}#Const.{1,3}P=1.{1,3}#EndIf` | High | Guard repair pattern |
| VBDirective | `(#\|%23)(If\|Const\|End.?If\|ExternalSource)\b` | High | VB preprocessor directives in the request |
| WinSxSCarrier | `(/\.\.\.){3,}/Windows/WinSxS/\|aspnet_webadmin_b03f5f7f11d50a3a` | High | Traversal to the WinSxS carrier |
| PoCMarker | `NEMESIIS\|__NEM_\|NMS-[0-9a-f]{4}\|X-Marker\|nmsldr` | High | PoC or loader markers |
| LoaderReadback | `/o_[a-z0-9]{6}\.txt\s` | Medium | GET of an output file |
| EncodedQuote | `%u(0022\|201[cd]\|ff02\|202[89])\|%E2%80%(9C\|9D\|A8\|A9)\|...` | Medium | Injection characters in the request |
| KnownSourceIP | Six specific IPs (line 290--291) | Medium | Published source IPs |
| Cookieless | `/\(X\(A\)\)/` | Low | Cookieless session |
| LongPath | `\s/[^\s?]{250,}\s` | Low | Path >= 250 characters (only with IncludeLowFidelity) |
| Padding | `((\\\|%5c)\.\.){6,}\|s{40,}` | Low | Long traversal runs or filler |
| QuestionInPath | Literal `?` in logged path | Low | Only with IncludeLowFidelity |

A WinSxSCarrier request that got 404/400 and names a carrier folder this host does not have
drops to Medium (line 1278--1283).

**PayloadRules** decode what the injected code does (lines 514--529):

| Action | Regex (abbreviated) |
| --- | --- |
| VulnCheck | `NEMESIIS-RCE\|__NEM_\|NEMESIIS:` |
| Recon | `AppDomainAppPath\|Directory\.Get(Files\|Directories)\|...` |
| KeyTheft | `MachineKeySection\|ValidationKey\|DecryptionKey\|s_autogenKeys\|...` |
| CommandExec | `Diagnostics\.Process\|ProcessStartInfo\|cmd\.exe\|powershell` |
| OutputReadback | `WriteFile\(\|TransmitFile\|ReadAllText\|o_[a-z0-9]{6}\.txt` |
| FileWrite | `WriteAllText\|WriteAllBytes\|File\.(Create\|Copy\|Move)\|...` |
| Download | `WebClient\|DownloadFile\|DownloadString\|HttpClient\|...` |
| InMemoryLoad | `Assembly\.Load\|CurrentDomain\.Load\|CompileAssemblyFromSource\|...` |
| Reflection | `GetMethod\(\|GetField\(\|BindingFlags` |
| Persistence | `schtasks\|sc(\.exe)?...create\|New-Service\|Register-ScheduledTask\|...` |
| InputFromRequest | `Request\.(Headers\|Form\|Cookies\|InputStream\|Params\|QueryString)\(` |

The Payload column shows the constructor body made readable (URL-decoded, U+2028 to `; `,
encoded quotes to `"`). **Feeds levels 1--4** depending on Actions and status.

**Result columns.** EventTime, CarrierOnHost, Confidence, Indicators, Actions, Payload,
ClientIP, Method, Status, SubStatus, Win32Status, UriStem, UriQuery, UserAgent, NoUserAgent,
Referer, Username, ServerIP, Port, Site, HttpErrReason, CarrierFolder, Not404,
UriStemLength, TimeTaken, ScBytes, CsBytes, XForwardedFor, Line, OSPath, Seen, LogFiles.

### CodeGenYara

**What it collects.** YARA scan of files under `Temporary ASP.NET Files` (default glob plus
custom `tempDirectory` locations found in `web.config` files) created or modified after
DateAfter. File regex: `.vb`, `.dll`, `.cmdline`, `.rsp`, `.out`, `.err`, `.compiled`.

**What counts.** Six YARA rules (lines 553--677):

- `NemesIIS_VB_CodeDOM_Breakout` (strict): `#ExternalSource`, `Shared Sub New`,
  `HttpContext.Current.Response`, WinSxS carrier, guard patterns, injection bytes
  (`E2 80 9C/9D/A8`).
- `NemesIIS_VB_Carrier_Source_Loose` (review): WinSxS `aspnet_webadmin_b03f5f7f11d50a3a`.
- `NemesIIS_PoC_Generated_VB_Source`: PoC markers `NEMESIIS-R`, `CE:`, `X-NemesIIS`.
- `NemesIIS_PoC_Compiled_DotNet_Assembly`: MZ header with PoC marker strings.
- `EXPL_NemesIIS_CVE_2026_142748_VB_Injection_Dec26` (Florian Roth, X__Junior, DRL 1.1):
  hex injection bytes in generated source or compiled DLL.
- `CodeGen_AppWeb_Suspicious_Assembly`: `App_Web_` with `ProcessStartInfo`, `WebClient`,
  `cmd.exe`, `powershell`, `whoami`.

A hit means the injected code was compiled. **Feeds level 2.**

**Result columns.** Rule, Description, OSPath, Size, Mtime, Btime, HitName, HitOffset,
SHA256.

### CompiledPages

**What it collects.** `.compiled` records from `Temporary ASP.NET Files`, enriched with the
App_Web assembly timestamps and the source file path from the IIS application map.

**What counts.**

- `NemesIISPayload` (High): compiled path or dependencies hold a NemesIIS payload or WinSxS
  carrier (regex: `WinSxS|aspnet_webadmin|Shared.{1,8}Sub.{1,8}New|HttpContext\.Current|...`).
- `SourceMissing` (Medium): page compiled after DateAfter whose source file is gone.
- `CompiledAfterDate` (Low): timeline row.

**Feeds level 2.**

**Result columns.** CompileTime, Confidence, Indicators, AppFolder, VirtualPath, PageType,
ResultType, FileDeps, SourcePath, SourceCandidate, Assembly, AssemblyPath, AssemblyBtime,
AssemblyMtime, OSPath.

### WebShells

**What it collects.** YARA sweep of server-side scripts and configs in every IIS site root
and `\inetpub` on every fixed drive (not date-limited). File extensions scanned:
`.aspx`, `.ashx`, `.asmx`, `.asax`, `.ascx`, `.asp`, `.asa`, `.cer`, `.cdx`, `.cshtml`,
`.vbhtml`, `.svc`, `.soap`, `.config`.

**What counts.** Four web-shell YARA rules (lines 681--753):

- `WebShell_Script_Process_Start`: `ProcessStartInfo` / `WScript.Shell` with `Request.*`.
- `WebShell_Script_Assembly_Loader`: `Assembly.Load` with `Request.BinaryRead` /
  `FromBase64String`.
- `WebShell_Script_Eval_Request`: `eval(Request...` / JScript one-liners.
- `WebShell_WebConfig_Embedded_Code`: `web.config` with embedded `<% ... %>` or
  `runat="server"` and execution functions.

Reported web-shell names (`KnownWebShellNameRegex`, line 453):
`^(ant|nxw3b|h|w[0-9a-f]{6,16}|_vti_[0-9a-f]{6})\.aspx$`

Bin DLLs: `BinDllYara` (line 758--768) detects self-registering assemblies
(`PreApplicationStartMethodAttribute`, `DynamicModuleUtility.RegisterModule`). An unsigned
self-registering DLL is Medium; an unsigned DLL from a writable folder is High.

Files with altered timestamps are still scanned. Files changed together (BulkChangeCount
within BulkChangeWindowSec) collapse into one BulkChange row. **Feeds level 5.**

**Result columns.** Btime, Confidence, Indicators, Description, OSPath, Size, Mtime, Ctime,
Atime, NTFS, SHA256, Upload.

### TempFiles

**What it collects.** Command output files and dropped tooling in `Windows\Temp` and profile
TEMP folders app pools write to (`TempGlobs`, line 384--385).

File name regex (`TempFileRegex`, line 387--388) includes:
`o_[a-z0-9]{6}\.txt`, `[oe]`, `nmx_[0-9a-f]{8}\.txt`, `nem_[0-9a-f]{8}\.txt`,
`zz_probe\.txt`, `KB\d+\.tmp`, `gp\.exe`, `iis2\.exe`, `finalnimagent\.exe`,
`svchost\.exe`, `conhost\.exe`, `nm-helper\.exe`, `install\.ps1`, `nc\.ps1`,
`nms\d+\.txt`, `nemesis_part_\d+\.txt`, `nemesis_collect\.ps1`, `p\.ps1`,
`ps_[0-9a-f]{8}\.dat`, `biont_status\.log`, `hwa_status\.log`, `config_oegzvp\.tmp`,
`chrome-\d+\.exe`, `.+\.sys`, `.+\.bat`.

**What counts.** Indicators assigned by name pattern (lines 1573--1584): "Command output",
"Writable folder probe" (`zz_probe.txt`), "whoami output" (`KB*.tmp`), "GodPotato"
(`gp.exe`), "Masquerading binary" (`svchost.exe`, `conhost.exe`), "Reported payload",
"XMRig", "PowerShell loader", "Key or credential loot" (`nemesis_part_*.txt`), "Driver in
Temp". An `o`/`e` pair (`OEPair`) or base64/CLIXML content (`EncodedOrPsOutput`) raises
confidence. `MarkerInContent` flags NEMESIIS end markers or IOC patterns in the first 4 KB.

**Feeds levels 3--4** depending on content.

**Result columns.** OSPath, Size, Mtime, Btime, Indicator, MarkerInContent, OEPair,
EncodedOrPsOutput, Confidence, SHA256, Head.

### ProcessEvents

**What it collects.** Sysmon Event 1 and Security Event 4688 (`ProcessEventLogs` parameter).
Reports any child of `w3wp.exe`; any process running as an app pool account
(`IIS APPPOOL\*` / `S-1-5-82-*`, and custom `processModel` accounts) at any depth; an IOC
in the command line or parent command line (`CommandLineRegex`, line 430); an app pool
account starting a SYSTEM process; a `w3wp` child or app pool process running from
`DropPathRegex`; and compiler command lines with injection characters. Security 4663 carrier
reads and codegen writes (needs SACLs).

The `CommandLineRegex` (line 430) is a large pattern that matches specific file paths,
command patterns and IP addresses observed in NemesIIS intrusions. It includes (abbreviated):
`\\Windows\\TEMP\\o_[a-z0-9]{6}\.txt`, `set /a \d{8}-1`, `findstr.*machineKey`,
`GodPotato`, `aspnet_regiis.*-pd`, `AutoGenKey`, `ValidationKeyInternal`,
`DecryptionKeyInternal`, `zz_probe`, specific C2 IP addresses, `trycloudflare.com`,
`certutil.*-urlcache`, `svc_iis`, and many more.

`PrecedingCompile` is the last `w3wp` compiler start within `CompileWindowSec` (default 120
seconds): a process right after a compile is High.

**Feeds levels 3--5.**

**Result columns.** EventTime, Computer, EventSource, Indicator, Confidence,
PrecedingCompile, ParentImage, Image, CommandLine, ParentCommandLine, User, ParentUser,
SubjectUserSid, TargetUserSid, LogonId, ProcessGuid, ParentProcessGuid, ObjectName, OSPath.

### LiveProcesses

**What it collects.** Running processes up to four levels below `w3wp.exe`, processes
running as an app pool account, app pool to SYSTEM children, IOC command lines, and
reported tools in `Windows\Temp`.

**Feeds level 5** (live descendants or High live processes).

**Result columns.** Pid, Ppid, Name, Exe, CommandLine, Username, CreateTime, Indicator,
Confidence, W3wpDepth, ParentName, ParentCommandLine, ParentUser, SHA256.

### Network

**What it collects.** Live connections to reported C2 addresses (`C2IPRegex`, line 433).
Addresses include `179.43.175.22`, `179.43.140.215`, `38.33.137.165`, `132.243.175.158`,
`198.211.104.54`, and others.

**Feeds level 5.**

### PowerShellEvents

**What it collects.** Windows PowerShell 400 (full command line, on by default) and
Operational 4104 script blocks. `-EncodedCommand` is decoded.

**What counts.** `PowerShellRules` (lines 502--513):

| Rule | Regex (abbreviated) |
| --- | --- |
| EncodedCommand | `-e(c\|n[a-z]*)?\s+[A-Za-z0-9+/=]{16,}` |
| FromBase64 | `FromBase64String` |
| InvokeExpression | `\biex\b\|Invoke-Expression` |
| WebRequest | `\birm\b\|Invoke-RestMethod\|...` |
| FormatSlash | `\[char\]47\|\{0\}\{0\}` |
| MachineKey | `ValidationKeyInternal\|DecryptionKeyInternal\|machineKey\|AutoGenKey\|aspnet_regiis.*-pd` |
| WebConfigAccess | `WebConfigurationManager\|connectionString\|web\.config` |
| Reflection | `NonPublic\|BindingFlags\|Add-Type.*System\.Web` |
| WritableProbe | `zz_probe\|GetDirectories\|WriteAllText` |
| AccountChange | `New-LocalUser\|net1?.*user.*/add\|svc_iis` |

High = an IOC or an app pool user with a rule hit. Medium = app pool user or MachineKey hit.

**Feeds levels 3--4.**

### UsnJournal

**What it collects.** USN journal records on every NTFS drive matching `UsnPathRegex`
(line 531--533), including files already deleted. Indicators:

- `WritableProbe`: `zz_probe.txt` create/delete pairs.
- `CommandOutput`: `o_*.txt`, `[oe]`, `KB*.tmp`, `nmx_*`, `nem_*`, `nms*`.
- `ReportedWebShellName`: matches `KnownWebShellNameRegex`.
- `Tooling`: exploit tools, loaders, side-loaded DLLs.
- `CodeGen`: `.vb` / compiler files in `Temporary ASP.NET Files`.
- `WebScriptChange`: scripts and configs in web roots.

Overwrite counts on `%TEMP%\o` approximate the number of commands run.

**Feeds levels 3--4.**

### AspNetErrors

**What it collects.** ASP.NET Application Event 1309 and 1310 events with NemesIIS traces:
WinSxS carrier, traversal, injected VB, PoC markers, encoded quotes, compilation errors.

**Feeds level 2.**

### AccountsAndPersistence

**What it collects.** Security Events 4720 (account created), 4722, 4724, 4728, 4732,
4738, 4756 (group membership); 4698 (scheduled task created); System 7045 (service
installed). Plus local accounts matching `AccountNameRegex` (line 539--540):
`svc_iis`, `svc32`, `nmsadm`, `NmsRna`, `MicrosoftEdgeUpdateTask[0-9a-f]{4}`,
`WinWatchdog`, `WinComponent`, `WinUpdate`, `ZV7HqjIjz5`.

`PersistenceRegex` (line 542--544) matches staging folders, encoded or download commands,
LOLBins and known paths.

**Feeds level 5.**

### IISModules

**What it collects.** Native modules (`globalModules`), ISAPI filters, ISAPI extension
handlers and managed modules/handlers from `applicationHost.config` and site/framework
`web.config` files. Native DLLs are checked with Authenticode. High = unsigned or untrusted
DLL created or modified after DateAfter or in a writable folder.

**Feeds level 5.**

### Crashes

**What it collects.** Bug check 0x3B / 0x12E (IIS2Bleed can crash HTTP.sys), unexpected
shutdowns, dump files.

### IIS2BleedLogs

**What it collects.** Per log file and client IP, 8.3 short-name requests (e.g. `WEB~1.CON`)
and 206 responses. Short name + 206 from one client is the pattern to review.
`ConfigShortNameRegex`: `/(WEB|MACHIN|CONNEC|APPSET)[^/]{0,3}~\d+\.CON(/|$)`.

### AuthBypassLogs

**What it collects.** CVE-2026-105519 heuristic: anonymous successful (200) requests to
paths that `web.config` restricts (deny `users="?"` or `"*"`). `OddPathRegex` marks URIs
with path-equivalence anomalies (`%`, `;`, `::`, `\\`, `//`, `~`, trailing `.`).

### ViewStateEvents

**What it collects.** ASP.NET Application Event 1316 (ViewState validation failure). The
artifact notes: "A forged ViewState with the correct leaked key does NOT log this" (line
196).

## Sources of `Windows.Applications.NemesIISExposure`

### Summary

One row per host with an exposure verdict, patch state of each CVE with its fix KB and fixed
build, the OS build, `http.sys` and `System.Web.dll` versions, last boot time and whether a
reboot is pending.

**How exposure is decided** (lines 457--471): IIS not installed = "Not exposed"; no managed
app pool in use = "Low"; W3SVC not running = "Low"; `System.Web.dll` below the fixed build
= "EXPOSED"; patched but reboot pending = "Patched on disk, reboot pending"; patched =
"Patched"; WinSxS carrier present but patch state unclear = "Exposed unless patched".

**How NemesIIS patch state is decided** (lines 262--290): the fixed `System.Web.dll` builds
are `4.8.4813.0` (4.8), `4.8.9366.0` (4.8.1), `4.7.4152.0` (4.6.2 to 4.7.2). The 3.5
runtime has no single fixed build.

### AppPools / Sites

Managed pools, identities, bindings, physical paths. `PrivilegedIdentityRegex` (line 81):
`LocalSystem|SpecificUser`.

### Framework

.NET Framework release keys and `System.Web.dll` versions compared to the fixed builds for
CVE-2026-142748.

### Carrier

WinSxS `aspnet_webadmin` `default.aspx` carrier files, with SHA-256.

### WebConfig

`targetFramework` / legacy path handling / `tempDirectory`, and the CVE-2026-105519
preconditions: Forms authentication and configuration-based access restrictions. Legacy path
handling is on by default for apps targeting below 4.6.2 or with no `httpRuntime
targetFramework` (lines 549--558). Also detects explicit `machineKey` in `web.config`.

### Hotfixes

Installed updates (`Win32_QuickFixEngineering`).

### IISPatch

CVE-2026-105519 (out-of-band update): OS build / UBR against fixed builds. `PatchState`
says "NOT ACTIVE" when the build or KB is fixed but a reboot is still needed (lines
327--342).

### HttpSysPatch

CVE-2026-145705 (IIS2Bleed): OS build / UBR against published fixed builds. HTTP.sys is a
kernel driver: the running copy is the one loaded at boot. Windows Server 2016 is not in
Microsoft's affected list: reported as "Unconfirmed" (lines 356--358).

### HttpProtocols

HTTP/2 and HTTP/3 registry state. Mitigation = all disabled. Registry keys under
`HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`: `EnableHttp2Tls`,
`EnableHttp2Cleartext`, `EnableHttp3`.

### ShortNames

Per `web.config`, whether the file has an 8.3 short name (`WEB~1.CON` to `WEB~4.CON` are
tested) and whether it holds an explicit `machineKey`. `LeakExposure` rating: "High:
reachable by short name and holds an explicit machineKey" / "Low: reachable by short name, no
explicit machineKey" / "Low: explicit machineKey but no short name found" / "None" (lines
683--688). Also shows the NTFS 8.3 creation policy.

### MachineKeys

`web.config` files with an explicit `machineKey` or connection strings. The artifact states:
"Key values are NOT returned. Rotate after patching" (line 57). Checks:
`ExplicitMachineKey`, `MachineKeyInSplitConfig` (configSource), `HasConnectionStrings`,
`RunAllManagedModules`.

## Machine keys in the artifacts

The exposure artifact checks for explicit `machineKey` elements in `web.config` using the
regex `<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-F]{16,}` (line 537, 674).
Key values are not returned (stated at line 57). The `ShortNames` source rates the IIS2Bleed
leak exposure based on whether the file has an 8.3 short name and holds an explicit key.

The detection artifact's `PowerShellRules` MachineKey rule (line 509) matches
`ValidationKeyInternal|DecryptionKeyInternal|machineKey|AutoGenKey|aspnet_regiis.*-pd`.
The `CommandLineRegex` (line 430) includes `findstr.*machineKey`, `AutoGenKey`,
`ValidationKeyInternal`, `DecryptionKeyInternal`, `aspnet_regiis.*-pd`. The `PayloadRules`
KeyTheft action (line 521) matches `MachineKeySection|ValidationKey|DecryptionKey|
s_autogenKeys|GetApplicationConfig|...`.

The detection artifact does not read the registry `AutoGenKeys` values directly; it matches
the commands that read them (`reg query` with `AutoGenKeys` in the command line, via
`CommandLineRegex`). The exposure artifact does not read registry keys.

## Agreement and difference with vendor documents

### Agreements

- The compromise levels align with what `campaign.md` section 4 describes stage by stage:
  initial access (level 1--2), execution (level 3), discovery and credential access (level
  4), persistence and C2 (level 5).
- The command output file names (`o_[a-z0-9]{6}.txt`, `nmx_*`, `nem_*`) match exactly what
  `vulnerability.md` section 2.6 records from Sophos and Huntress (reported).
- The web-shell name regex (`_vti_[0-9a-f]{6}`, `ant`, `h`, `w[0-9a-f]{6,16}`) matches what
  `vulnerability.md` section 2.6 records from Huntress, eSentire and Infrawatch (reported).
- The `zz_probe.txt` writable-folder probe is in the artifact's TempFiles and UsnJournal; it
  is not named in `vulnerability.md` or `campaign.md` (new from the artifact).
- The carrier file path under WinSxS (`aspnet_webadmin_b03f5f7f11d50a3a`) matches what
  Huntress and Sophos describe (`vulnerability.md` section 1).
- Event ID 1316 for ViewState validation failure after key rotation matches `persistence.md`
  section 3.2 (reported, CSA and Huntress).
- The remark that a forged ViewState with the correct key does NOT log Event 1316 matches
  CSA's statement in `persistence.md` section 3.2.
- The fixed `System.Web.dll` builds are consistent with the OffSeq toolkit referenced in
  `vulnerability.md`.

### Differences and additions

- The artifact introduces Event IDs 1309 and 1310 (ASP.NET errors from the compilation of
  injected code) in the `AspNetErrors` source. `vulnerability.md` section 2.3 notes that
  "Application Event ID 1309 is not confirmed in any source read." The artifact uses these
  events with specific indicators (WinSxS carrier, injected VB, encoded quotes) rather than
  as a general detection.
- The artifact's `CommandLineRegex` includes many more specific indicators than any single
  vendor report: specific C2 IPs, tool hashes, staging paths, EDR-killer status logs,
  scheduled-task names, service names and miner indicators. These are consolidated from
  multiple reports.
- The artifact tracks `nemesis_part_*.txt` (key loot files), `nemesis_collect.ps1` (loader),
  `ps_[0-9a-f]{8}.dat` (PsRun), `biont_status.log` and `hwa_status.log` (EDR killer status),
  `config_oegzvp.tmp`, and `Chrome-*.exe` (miners): none of these are named in the existing
  research documents.
- The artifact's `IISModules` source checks for unsigned native and managed IIS modules: this
  maps to T1505.004 (IIS Components), which `evidence-formats.md` notes is not in
  `activities.json`.
- The artifact introduces the `BinDllYara` rule for self-registering assemblies
  (`PreApplicationStartMethodAttribute`, `DynamicModuleUtility.RegisterModule`): this
  persistence mechanism is not described in any vendor report in the existing documents.
- The artifact introduces `AuthBypassLogs` for CVE-2026-105519, which the existing documents
  mention only in passing.
- The artifact tracks the `NemesIIS Autohunt` worm indicators: scheduled tasks `WinDefUpd`
  and `WinDefUpdBoot`, which match what Microsoft describes in `campaign.md` section 3.8.

## How slopMop reads such a collection now

Velociraptor writes query results as JSON Lines unless another format is asked for: its
command-line documentation says of `query --output` that a result is written "in a format
other than JSONL (which is the default format)" only with `--format`, and gives the formats
of `query` and of the offline `collector` as `text`, `json`, `csv` and `jsonl` (read in
source, `Velocidex/velociraptor-docs` at ca9e95f, `content/docs/cli/commands/query/index.md:39,
125-127` and `content/docs/cli/commands/collector/index.md:22`). That the results of a
collection lie in one file for each source is not confirmed from the documentation read.
`roles.json` lists `.json` and `.jsonl` as
`output` extensions (read in source, `internal/inventory/roles.json`). `formats.json` lists
`.json` and `.jsonl` as structured formats with the `json` parser (read in source,
`internal/structured/formats.json`).

slopMop reads a JSON Lines file as structured JSON: each line is a JSON object whose field
names are the column names the artifact returns. The `command_fields` list in `formats.json`
(`commandline`, `processcommandline`, `parentcommandline`, etc.) tells slopMop which fields
hold commands. A CSV file (`.csv`) is listed as an `output` extension but not as a structured
format, so it is read as plain text.

**What slopMop reads from the artifact's result columns:**

| Artifact source | Column | slopMop reads it as | File checked |
| --- | --- | --- | --- |
| ProcessEvents | CommandLine | a command (`commandline` is a command field) | `formats.json` |
| ProcessEvents | ParentCommandLine | a command (`parentcommandline`) | `formats.json` |
| PowerShellEvents | Text | text (no matching command field) | `formats.json` |
| PowerShellEvents | Decoded | text (no matching command field) | `formats.json` |
| NemesIISLogs | Line | text (no matching command field); a line that holds an exploit request is read for the code it injects, with `+` for each space | `formats.json`, `internal/trace/injected.go` |
| NemesIISLogs | Payload | text (no matching command field): the body the artifact made readable has no line separator left, so it is read for no injected code | `formats.json`, `internal/injection/injection.go` |
| TempFiles | Head | text (no matching command field) | `formats.json` |
| All sources | Confidence, Indicators, Indicator | text | `formats.json` |
| All sources | OSPath, SHA256 | text; SHA256 is an indicator type in `indicators.json` | `indicators.json` |
| Network | RemoteIP | text; matched as an IP indicator | `indicators.json` |

`activities.json` recognises `RegistryQuery` (T1012), `FileDownload` (T1105),
`RuntimeCompilation` (T1027.004), `SignedBinaryProxyExecution` (T1218/T1127),
`ScheduledTaskCreation` (T1053.005) and `CredentialFileRead` (T1552.001) in command fields
(read in source, `internal/activity/activities.json`). These match commands the artifact
reports in `ProcessEvents.CommandLine` and `PowerShellEvents.Text`.

`activities.json` reads `appcmd` handed `machineKey`, `findstr` handed `machineKey`,
`validationKey` or `decryptionKey`, `aspnet_regiis -pd` and a `reg query` of the
`AutoGenKeys` as `MachineKeyRead` (T1552.001, T1552.002). It holds no pattern for an
`.aspx` web shell or a command that writes one, or for IIS module installation; its
web-shell activities read PHP (checked: `evidence-formats.md` section 9 states each).

`exposures.json` lists `machinekey`, `validationkey` and `decryptionkey` as API-key
field-name suffixes, so a plain-text line containing `validationKey="AABBCCDD..."` is
matched (read in source, `internal/exposure/exposures.json`).

slopMop reads an IIS W3C log file by its requests (`internal/weblog`;
`docs/03-Architecture.md` section 10; `evidence-formats.md` section 1), and the code a
request injects with the commands it starts. The `NemesIISLogs` Line column is a text
value of a JSON file, which `weblog` does not take for a log (`docs/03-Architecture.md`
section 10): it is searched as plain text, as every other text value of the collection
is, and a value that holds an exploit request as the log writes it is read for the code
it holds, as a line of any file that is no log is (`evidence-formats.md` section 8). Such
a value has no time of its own, so what it shows stands at the time of its file.

slopMop reads the files `CodeGenYara` and `CompiledPages` look at, where a collection
holds them: the generated source, the preservation file and the assembly of a compiled
page, each for the code the path of its page holds (`evidence-formats.md` section 8).

## Not confirmed

| Claim | Reason |
| --- | --- |
| A collection holds one result file for each source of an artifact | The documentation read gives the result formats and the default, not the layout of a collection's files |

All artefact descriptions are read from `NemesIIS.yaml` and `NemesIISExposure.yaml` at the
stated lines, and the statements about slopMop from the named files.

## Sources

| # | Source | Read in full | Reference |
| --- | --- | --- | --- |
| 1 | `NemesIIS.yaml` | Yes (2,459 lines) | `Velocidex/velociraptor-docs` commit `ca9e95f`, `content/exchange/artifacts/NemesIIS.yaml` |
| 2 | `NemesIISExposure.yaml` | Yes (724 lines) | `Velocidex/velociraptor-docs` commit `ca9e95f`, `content/exchange/artifacts/NemesIISExposure.yaml` |
| 2a | Velociraptor command-line documentation | The pages cited | `Velocidex/velociraptor-docs` commit `ca9e95f`, `content/docs/cli/commands/query/index.md`, `content/docs/cli/commands/collector/index.md` |
| 3 | `formats.json` | Yes | `internal/structured/formats.json` |
| 4 | `roles.json` | Yes | `internal/inventory/roles.json` |
| 5 | `activities.json` | Yes | `internal/activity/activities.json` |
| 6 | `exposures.json` | Yes | `internal/exposure/exposures.json` |
| 7 | `evidence-formats.md` | Yes | `docs/research/nemesiis/evidence-formats.md` |
| 8 | `vulnerability.md` | Yes | `docs/research/nemesiis/vulnerability.md` |
| 9 | `campaign.md` | Yes | `docs/research/nemesiis/campaign.md` |
| 10 | `persistence.md` | Yes | `docs/research/nemesiis/persistence.md` |
