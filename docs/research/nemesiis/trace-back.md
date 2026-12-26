# NemesIIS trace-back: from an IIS server's evidence to the action that caused it

What an investigator sees on an IIS server compromised through CVE-2026-142748
(NemesIIS), traced back to the request that reached it, the code that ran after
it, and the operator or agent framework behind it. The victim is one kind of
host: a Windows server running IIS with classic ASP.NET on the .NET Framework.
The attacker's side has three layers: the crafted HTTP request; the injected code
and its child processes on the server; and the operator or agent framework that
dispatched them, ARTEX where a publisher ties the activity to it, another tool
or a person where a publisher says so, unknown where none says. Read from the
vendor pages listed in the sources table (Sophos, Huntress, eSentire, Infrawatch,
Microsoft, CSA, Rapid7, Arctic Wolf, Elastic, Vectra, OffSeq, BLuef0x27), from
BaaRai/ARTEX at e9d4217, and from the Velociraptor NemesIIS artifacts
(`Velocidex/velociraptor-docs` at `ca9e95f`). `trace-back.md` in the ARTEX
folder records the general ARTEX trace-back; this document records only what is
specific to the NemesIIS campaign.

## Part 1. How an action reaches the IIS server

### 1.1 The exploit request

An attacker sends one unauthenticated GET request to any `.aspx` endpoint on
a vulnerable IIS server. The path contains Unicode quotation marks (U+201C,
U+201D as `%E2%80%9C`, `%E2%80%9D`) and a line separator (U+2028 as
`%E2%80%A8`), which chain three logic flaws in IIS and ASP.NET path processing
(reported, Sophos): a path longer than 259 characters bypasses the traversal
check; cookieless session processing lets part of the query string become part of
the path; and the VB.NET code generator writes the unescaped path into the source
code it compiles. The result is code injection into a type initialiser that runs
before the error response (reported, Huntress). No custom application or
non-default configuration is required (reported, Sophos).

### 1.2 What ran on the server after the request

The IIS worker process `w3wp.exe` compiles the injected VB.NET code (via
`vbc.exe`), loads the resulting assembly (`App_Web_default.aspx.*.dll`), and
executes the type initialiser. The injected code runs with the application pool
identity, typically `IIS APPPOOL\<pool name>` or `NT AUTHORITY\NETWORK SERVICE`
(reported, Sophos). From there it spawns child processes: `cmd.exe` for discovery
and post-exploitation, `powershell.exe` for stagers and encoded commands,
`msbuild.exe` for inline code execution (reported, Sophos; reported, Huntress;
reported, eSentire; reported, Microsoft).

### 1.3 The operator or agent framework behind it

Three layers stand behind the post-exploitation:

| Layer | Evidence the publishers print |
| --- | --- |
| **ARTEX (confirmed)** | Microsoft: `cmd /c echo artex-7421` one second after exploitation (reported, Microsoft). eSentire: ARTEX panel at `179.43.140[.]215` with TLS CN `artex-panel`, `ARTEX-P5` stager markers (reported, eSentire). Infrawatch: logs call tasks "intents" (ARTEX's term), scripts ran from ARTEX's container directory, helper script names matched other ARTEX intrusions (reported, Infrawatch). |
| **ARTEX-style (not confirmed ARTEX)** | Bitdefender: same script ran byte-for-byte on 6 servers in 6 organisations; no ARTEX markers or hosts; Bitdefender calls these "ARTEX-style" (reported, CSA citing Bitdefender). |
| **Unknown operator** | eSentire's 21-minute, 211-command session: "no obvious AOF self-labels" but "the pace of the command execution and adaptation suggests an AOF or human attacker using an LLM" (reported, eSentire). Huntress: on nearly a third of impacted servers, attackers went beyond initial exploitation to deploy payloads, establish persistence, or run hands-on commands (reported, Huntress). |

No published source gives a definitive forensic test to distinguish ARTEX from
another agentic framework or a manual operator using a model (reported,
eSentire; reported, Microsoft).

## Part 2. What the server shows

Each entry states what the victim sees, what caused it, why, whether the
victim can see it, the condition and strength (using the Velociraptor artifact's
compromise levels where applicable), the ATT&CK technique, and where it stands
in the framework's own folder. Entries are grouped by where the evidence is
found, in the order an intrusion runs.

### 2.1 IIS W3C access log and HTTPERR

#### Exploit request in `cs-uri-stem`

| Part | Holds |
| --- | --- |
| **What the victim sees** | A GET request with a `cs-uri-stem` containing Unicode curly quotes and U+2028 line separators, targeting a path under `Windows/WinSxS/.../aspnet_webadmin.../default.aspx` with `/`.`/` traversal segments. Paths of 250 to 298 characters with padding. IIS logs the field decoded, so U+2028 appears as the character itself and can break line-by-line parsers (reported, Sophos; reported, Huntress; read in source, OffSeq README; read in source, BLuef0x27 README). HTTP status does not reliably indicate success: 66 of 128 requests returned 500, 47 returned 200 on one Huntress-observed server (reported, Huntress). |
| **What caused it** | The NemesIIS exploit (CVE-2026-142748). Public PoC published by VulnCheck on 2026-12-08 (reported, CSA; reported, Huntress). Where ARTEX is the framework: Infrawatch reports the actor downloaded public PoC code, then built 23 exploit variants and sent up to 363 HTTP requests at a single target (reported, Infrawatch). |
| **Why** | To inject and execute VB.NET code on the server without authentication (T1190). |
| **Visible to the victim** | Yes: in IIS W3C access logs. |
| **Condition and strength** | Always present for a NemesIIS intrusion. Strong. The Velociraptor artifact grades this at **level 1** (Attempted) or **level 2** (Reached compiler) depending on whether the payload compiled. The artifact's `BreakoutPrefix`, `VBConstructor`, `GuardRepair`, `WinSxSCarrier` and `VBDirective` indicators are High confidence; `EncodedQuote` is Medium (read in source, `Velocidex/velociraptor-docs` at `ca9e95f`, `NemesIIS.yaml` lines 252--291). A WinSxSCarrier request returning 404 against a carrier folder this host does not have drops to Medium (read in source, `NemesIIS.yaml` lines 1278--1283). |
| **Technique** | T1190 Exploit Public-Facing Application, Initial Access. |
| **In the framework's own folder** | Where ARTEX is the framework: the exploit request passes through ARTEX's recording proxy (`traffic/traffic.go`) and is indexed in `traffic/_index/index.sqlite` (read in source, BaaRai/ARTEX at e9d4217, `traffic/traffic.go:44`). |

#### Injected code in `cs-uri-stem`

| Part | Holds |
| --- | --- |
| **What the victim sees** | Lines of Visual Basic in the path of the request, each after a U+2028: `#If P=0`, `End Sub`, `Shared Sub New`, the statements, `End Sub`, `Sub R(__ctrl)`, `#Const P=1`, `#EndIf` and a comment mark, after an opening of a curly quotation mark and `,1)` (reported, Searchlight; reported, Huntress). The statements are the code that ran. SANS prints one that starts a command: `Dim o=CreateObject(“WScript.Shell”).Exec(HttpContext.Current.Request.Headers(“X-Cmd”))` (reported, SANS ISC). `injected-code.md` records every statement a publisher prints. |
| **What caused it** | ASP.NET writes the path of the page into a line directive of the source it compiles, unescaped (read in source, `microsoft/referencesource` at `ec9fa9a`, `System/compmod/microsoft/visualbasic/VBCodeProvider.cs:1694-1701`). The lines around the statements close the method the directive stands in, hold a shared constructor, and open the method again (reported, Searchlight). |
| **Why** | A shared constructor runs when the page class is first used, before the request ends in an error (reported, Searchlight). The statements confirm that code runs, start a command, or read a key inside the worker process. |
| **Visible to the victim** | Yes: in IIS W3C access logs, decoded, a space as `+`. A command the code takes from a request header or a body is not: the log holds the name of the header and not what it held (reported, Huntress citing SANS ISC; reported, Arctic Wolf). |
| **Condition and strength** | Present in every request of the type-initialiser form. Strong: the code is the attacker's own text. What it started is only as complete as the code: a command line taken from the request is absent, and one joined of pieces is read by joining them (`injected-code.md`, section 2). A path holds no `"`, `<`, `>` or `\|`, and the server compiles each of its slashes as a backslash (read in source, `mscorlib/system/io/pathinternal.cs:32-39`, `System.Web/Compilation/BaseCodeDomTreeGenerator.cs:894`). |
| **Technique** | T1190 Exploit Public-Facing Application, Initial Access; T1059 Command and Scripting Interpreter, Execution, where the code starts a command. |
| **In the framework's own folder** | Where ARTEX is the framework: the request is indexed by the recording proxy, as the entry above states. Whether the index keeps the header that carried a command is not known. Where the operator is unknown: not known. |

#### PoC markers in the response

| Part | Holds |
| --- | --- |
| **What the victim sees** | Response header `X-NemesIIS` with an 8-character hex value and body marker `NEMESIIS-RCE:<token>-<hostname>` (reported, Sophos; reported, Huntress; read in source, Infrawatch IOC table). Additional response body markers: `NEMESIIS-R`, `NEMESIIS-EXEC`, `NEMESIIS-FILE` (read in source, Infrawatch IOC table). |
| **What caused it** | The public PoC's confirmation code, which emits these markers to prove code execution (reported, Huntress). The marker-only PoC does not start another process, create a web shell, or establish persistence (reported, Huntress). |
| **Why** | To confirm that code injection succeeded. |
| **Visible to the victim** | Yes: in response headers and body, visible to the client. The response body is not normally recorded in IIS W3C logs, but the `sc-bytes` field shows the size. |
| **Condition and strength** | Only with the public PoC or variants that use the same markers. Strong as an indicator of NemesIIS exploitation when present. The Velociraptor artifact's `PoCMarker` indicator matches `NEMESIIS\|__NEM_\|NMS-[0-9a-f]{4}\|X-Marker\|nmsldr` at High confidence (read in source, `NemesIIS.yaml` line 265). |
| **Technique** | T1190. |
| **In the framework's own folder** | Where ARTEX is the framework: the response is indexed by the recording proxy (`traffic/traffic.go`). Where the operator is unknown: not known. |

#### PoC user agent

| Part | Holds |
| --- | --- |
| **What the victim sees** | `cs(User-Agent)` of `nemesiis-cve-2026-142748-poc` (read in source, Infrawatch IOC table; reported, Sophos). Infrawatch also observes `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` (exact string, nothing after it) for web-shell callbacks (read in source, Infrawatch IOC table). |
| **What caused it** | The public PoC sets this user agent. Infrawatch prints the truncated Mozilla string for the calls to its web shells; which tool sends it is not stated (inferred: the client that manages the web shell). |
| **Why** | The PoC identifies itself; the truncated string is a minimal browser impersonation. |
| **Visible to the victim** | Yes: in `cs(User-Agent)`. |
| **Condition and strength** | Only with the public PoC or specific web-shell management tools. Strong when present; absent in many real intrusions. |
| **Technique** | T1190; T1071.001 Application Layer Protocol: Web Protocols. |
| **In the framework's own folder** | Where ARTEX is the framework: the user agent appears in the request indexed by the recording proxy. Where the operator is unknown: not known. |

#### HTTPERR log entries

| Part | Holds |
| --- | --- |
| **What the victim sees** | Exploit attempts that HTTP.sys rejected with a 400 before IIS processed them, recorded in `%SystemRoot%\System32\LogFiles\HTTPERR\` with client IP, verb, path, and reason code. OffSeq reports that 12 of 19 exploit attempts appeared only in HTTPERR, never reaching W3C logs (read in source, OffSeq README). |
| **What caused it** | HTTP.sys rejects paths that fail its own validation rules before passing them to the IIS request pipeline. |
| **Why** | The exploit path contains characters that HTTP.sys rejects under some conditions. |
| **Visible to the victim** | Yes: in HTTPERR logs. |
| **Condition and strength** | Present for a substantial fraction of exploit attempts. Strong as evidence that exploitation was attempted. The Velociraptor artifact parses HTTPERR with `HttpErrFieldRegex` and grades the HTTPERR reason: `Connection_Abandoned_By_(AppPool\|ReqQueue)\|AppOffline\|AppPoolTimer\|AppShutdown\|Disabled` means the request reached the application pool (read in source, `NemesIIS.yaml` lines 323--329). |
| **Technique** | T1190. |
| **In the framework's own folder** | Rejections by HTTP.sys do not reach the application and are not captured in ARTEX's recording proxy. Not known for any framework. |

#### Loader readback request

| Part | Holds |
| --- | --- |
| **What the victim sees** | A GET request for `/o_<6 random characters>.txt` in the IIS access log, reading back the output of a command that was redirected to that file (reported, Sophos; reported, Huntress). Huntress describes the GET as one that "reads the output file back into the response", with a random token in its path, and prints no line of it; a request whose injected code names the file fits that too (`injected-code.md`, Not confirmed). |
| **What caused it** | The injected code or a stager writes command output to a temp file; a subsequent request reads it back through the web server. |
| **Why** | To exfiltrate command output over HTTP when the exploit channel is one-way. |
| **Visible to the victim** | Yes: in IIS W3C access logs. |
| **Condition and strength** | Present when the attacker uses the output-file readback pattern. Medium. The Velociraptor artifact's `LoaderReadback` indicator matches `/o_[a-z0-9]{6}\.txt` at Medium confidence (read in source, `NemesIIS.yaml` line 286). |
| **Technique** | T1041 Exfiltration Over C2 Channel. |
| **In the framework's own folder** | Where ARTEX is the framework: the readback request is indexed by the recording proxy. Where the operator is unknown: not known. |

### 2.2 Application event log

#### ASP.NET compilation errors (Event IDs 1309 and 1310)

| Part | Holds |
| --- | --- |
| **What the victim sees** | ASP.NET Application Events 1309 and 1310 containing traces of WinSxS carrier paths, injected VB.NET code, PoC markers, encoded quotes, and compilation errors. |
| **What caused it** | The ASP.NET dynamic compilation pipeline logging errors from the injected code. |
| **Why** | The exploit causes the compilation pipeline to generate error events even when the injected code executes. |
| **Visible to the victim** | Yes: in the Application event log. |
| **Condition and strength** | Present when the compilation produces errors (not all exploit variants do). The Velociraptor artifact uses these events with specific indicators (`InjectedCode\|WinSxSCarrier\|PoCMarker`) and grades them at **level 2** (Reached compiler) (read in source, `NemesIIS.yaml`, `AspNetErrors` source, lines 1994--2032). No vendor report independently confirms Event 1309 in a NemesIIS intrusion; the artifact's use of it with NemesIIS-specific patterns is the only source (read in source, `NemesIIS.yaml` lines 159--163). |
| **Technique** | T1190. |
| **In the framework's own folder** | Server-side compilation events are not captured in ARTEX's own records. |

#### ViewState validation failure (Event ID 1316)

| Part | Holds |
| --- | --- |
| **What the victim sees** | Application Event ID 1316 recording an ASP.NET ViewState validation failure. After machine-key rotation, a forged ViewState using a stolen old key produces this event. Before rotation, forged requests signed with the current key are indistinguishable from valid ones (reported, CSA; reported, Huntress). |
| **What caused it** | An attacker submitting a forged ViewState payload signed with a stolen machine key to a server whose keys have been rotated. |
| **Why** | To execute code on a patched server via ViewState deserialisation, using keys stolen during the initial compromise. |
| **Visible to the victim** | Yes: in the Application event log, only after key rotation. The Velociraptor artifact notes: "A forged ViewState with the correct leaked key does NOT log this" (read in source, `NemesIIS.yaml` line 196). |
| **Condition and strength** | Only after key rotation. Medium as an indicator of ongoing attacker activity; absent when keys have not been rotated or when the attacker holds the current key. The artifact grades this at **level 5** (Active or persistent) when it represents persistence with stolen keys. |
| **Technique** | T1550 Use Alternate Authentication Material. |
| **In the framework's own folder** | Server-side ViewState events are not captured in ARTEX's own records. A forged ViewState request does pass through the recording proxy. |

#### Process creation events (Security Event 4688, Sysmon Event 1)

| Part | Holds |
| --- | --- |
| **What the victim sees** | `w3wp.exe` as the parent process launching `vbc.exe`, `csc.exe`, `cmd.exe`, `powershell.exe`, `msbuild.exe`, `whoami.exe`, `HOSTNAME.EXE` with full command lines (reported, Microsoft; reported, Sophos; reported, eSentire; reported, Huntress). Microsoft describes: about one second after `w3wp.exe` compiled the injected code, an ARTEX agent ran `cmd /c echo artex-7421` (reported, Microsoft). |
| **What caused it** | The injected VB.NET code spawning child processes for discovery and post-exploitation under the IIS worker process. |
| **Why** | To execute reconnaissance, credential harvesting, and payload delivery commands on the compromised server. |
| **Visible to the victim** | Yes: in Security Event 4688 (if process creation auditing is enabled) and Sysmon Event 1 (if Sysmon is installed). A server with neither Sysmon nor advanced auditing enabled has no process history for the exploitation window. |
| **Condition and strength** | Present whenever exploitation proceeds beyond the initial code injection. Strong. The Velociraptor artifact grades process events at **levels 3--5** depending on the commands run; a process right after a compile event within `CompileWindowSec` (default 120 seconds) is High confidence (read in source, `NemesIIS.yaml`, `ProcessEvents` source). |
| **Technique** | T1059.003 Command and Scripting Interpreter: Windows Command Shell; T1059.001 PowerShell; T1127.001 Trusted Developer Utilities Proxy Execution: MSBuild. |
| **In the framework's own folder** | Where ARTEX is the framework: the commands and their output appear in worker transcripts under `data/tasks/<id>/i<N>/` (read in source, BaaRai/ARTEX at e9d4217). Where the operator is unknown: not known. |

### 2.3 Compiled pages and temporary files

#### Compiled assemblies under Temporary ASP.NET Files

| Part | Holds |
| --- | --- |
| **What the victim sees** | Injected source files and resulting assemblies (`App_Web_default.aspx.*.dll`) under `%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\` and the 32-bit equivalent (reported, Huntress; reported, OffSeq). |
| **What caused it** | ASP.NET dynamic compilation of the injected VB.NET code. |
| **Why** | The compilation pipeline stores the generated source and compiled assemblies. |
| **Visible to the victim** | Yes: on the file system. |
| **Condition and strength** | Present whenever the injected code reaches the compiler. Strong. The Velociraptor artifact's `CodeGenYara` source scans these files with six YARA rules, including `NemesIIS_VB_CodeDOM_Breakout` (strict) and `NemesIIS_PoC_Compiled_DotNet_Assembly`, grading them at **level 2** (Reached compiler) (read in source, `NemesIIS.yaml` lines 553--677). The `CompiledPages` source enriches `.compiled` records with assembly timestamps and source file paths (read in source, `NemesIIS.yaml`). |
| **Technique** | T1059 Command and Scripting Interpreter (compilation as a side effect). |
| **In the framework's own folder** | Server-side compilation artefacts are not captured in ARTEX's own records. |

#### Command output files in temp folders

| Part | Holds |
| --- | --- |
| **What the victim sees** | Files named `o_<6 random characters>.txt` in `C:\Windows\Temp` or the NetworkService temp folder (reported, Sophos; reported, Huntress). Files named `nmx_<8 hex>.txt` with `__NEMESIIS_DONE__` appended (reported, Sophos; reported, eSentire). Files named `nem_<8 hex>.txt` with `NEMESIISEND9F3A` (reported, Sophos). Fixed output file `o` with `NEMESIIS-END` marker (reported, Sophos). |
| **What caused it** | The injected code or stager redirects command output to temp files for later retrieval. The naming conventions vary by exploit variant and operator. |
| **Why** | To capture command output when the HTTP response channel is insufficient or when commands run asynchronously. |
| **Visible to the victim** | Yes: on the file system. |
| **Condition and strength** | Present in most hands-on intrusions. Strong. The Velociraptor artifact's `TempFiles` source matches these patterns and grades them at **levels 3--4** depending on content; `MarkerInContent` flags NEMESIIS end markers in the first 4 KB (read in source, `NemesIIS.yaml` lines 387--388, 1573--1584). The artifact also tracks `zz_probe.txt` (writable-folder probe), `gp.exe` (GodPotato), `iis2.exe`, `ps_[0-9a-f]{8}.dat`, `nemesis_part_*.txt` (key loot), and `nemesis_collect.ps1` (loader) (read in source, `NemesIIS.yaml` lines 387--388). |
| **Technique** | T1074.001 Data Staged: Local Data Staging. |
| **In the framework's own folder** | Where ARTEX is the framework: the commands that write these files appear in worker transcripts; the file contents appear in the recording proxy if read back over HTTP. Where the operator is unknown: not known. |

### 2.4 Processes under `w3wp.exe` and their command lines

#### VB.NET compiler invocation

| Part | Holds |
| --- | --- |
| **What the victim sees** | `w3wp.exe` starting `vbc.exe` twice per compile. Huntress observed 182 `vbc.exe` processes for 91 compile events (reported, Huntress; reported, Microsoft). |
| **What caused it** | ASP.NET dynamic compilation of the injected code. |
| **Why** | The exploit works by injecting code into the compilation pipeline. |
| **Visible to the victim** | Yes: Sysmon Event 1 or Security Event 4688. |
| **Condition and strength** | Present for every successful exploit attempt. Strong. The Velociraptor artifact grades compiler events at **level 2** (Reached compiler) and uses `PrecedingCompile` to link subsequent processes to the compilation (read in source, `NemesIIS.yaml`). |
| **Technique** | T1059. |
| **In the framework's own folder** | Server-side compilation is a side effect of the exploit; not captured in ARTEX's own records. |

#### Discovery commands

| Part | Holds |
| --- | --- |
| **What the victim sees** | As children of `w3wp.exe`: `whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat -ano`, `net user`, `route print`, `set /a 12345678-1` (reported, Microsoft; reported, Sophos; reported, Huntress). |
| **What caused it** | Canned reconnaissance to confirm code execution and profile the server. Where ARTEX is the framework: Microsoft's Server A ran `cmd /c echo artex-7421` one second after exploitation, then discovery commands over 21 minutes (reported, Microsoft). |
| **Why** | To profile the host before deciding next steps. |
| **Visible to the victim** | Yes: Sysmon Event 1 or Security Event 4688. |
| **Condition and strength** | Present in most intrusions. The Velociraptor artifact grades canned recon (`whoami`, `hostname`, `systeminfo`, `set /a`) at **level 3** (Code executed): "it proves code ran, not that an operator was involved" (read in source, `NemesIIS.yaml` lines 27--29). Medium: these commands are common and not specific to NemesIIS. The `artex-7421` marker is strong where present (reported, Microsoft). |
| **Technique** | T1082 System Information Discovery; T1033 System Owner/User Discovery; T1049 System Network Connections Discovery. |
| **In the framework's own folder** | Where ARTEX is the framework: the commands and their output appear in worker transcripts under `data/tasks/<id>/i<N>/`. Where the operator is unknown: not known. |

#### Machine-key harvesting commands

| Part | Holds |
| --- | --- |
| **What the victim sees** | `appcmd list config /section:system.web/machineKey` (reported, Sophos; reported, Huntress). `findstr /s machineKey *.config` over .NET Framework configuration directories (reported, Sophos; reported, Huntress; reported, eSentire). `reg query "HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID>"` (reported, Huntress; reported, Sophos). `findstr /si /i /m "connectionString AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY machineKey EncryptionKey DecryptionKey DATABASE_URL" C:\inetpub\wwwroot\*` (reported, Huntress). `aspnet_regiis -pd "connectionStrings" -app "/..."` (reported, Huntress; reported, eSentire). |
| **What caused it** | Post-exploitation credential and key harvesting. Where ARTEX is the framework: CSA reports that agents spent roughly 20 minutes hunting machine keys, database credentials, and cloud identity endpoints (reported, CSA citing Microsoft). |
| **Why** | Machine keys enable persistence via forged ViewState after patching; database credentials and cloud tokens extend the compromise. |
| **Visible to the victim** | Yes: Sysmon Event 1 or Security Event 4688; Security Event 4663 for audited registry reads. |
| **Condition and strength** | Present in most hands-on intrusions. Strong as evidence of **level 4** (Hands-on) activity. The Velociraptor artifact's `CommandLineRegex` matches `findstr.*machineKey`, `AutoGenKey`, `aspnet_regiis.*-pd` and many more (read in source, `NemesIIS.yaml` line 430). The `PayloadRules` `KeyTheft` action matches `MachineKeySection\|ValidationKey\|DecryptionKey\|s_autogenKeys` in the injected payload itself (read in source, `NemesIIS.yaml` line 521). |
| **Technique** | T1552.001 Unsecured Credentials: Credentials In Files; T1005 Data from Local System; T1012 Query Registry. |
| **In the framework's own folder** | Where ARTEX is the framework: the harvesting commands and their output appear in worker transcripts. The stolen keys feed ARTEX's exploration graph as facts (read in source, BaaRai/ARTEX at e9d4217, `db/`). Where the operator is unknown: not known. |

#### Privilege escalation tools

| Part | Holds |
| --- | --- |
| **What the victim sees** | `certutil.exe` fetching `GodPotato-NET4.exe` from GitHub, saved as `C:\Windows\Temp\gp.exe` (reported, Huntress). EfsPotato and PrintSpoofer used to achieve `NT AUTHORITY\SYSTEM` on 31 of 81 compromised government servers (reported, Infrawatch). Microsoft: ARTEX attempted to retrieve and use PrintSpoofer and GodPotato; security controls blocked GodPotato (reported, Microsoft). Infrawatch: `ps64.exe`/`svc64.exe` (PrintSpoofer64) (read in source, Infrawatch IOC table). |
| **What caused it** | Publicly available privilege-escalation tools targeting the app-pool identity's token. |
| **Why** | To escalate from the app-pool identity to `NT AUTHORITY\SYSTEM`. |
| **Visible to the victim** | Yes: Sysmon Event 1 or Security Event 4688. |
| **Condition and strength** | Present when escalation is attempted. Strong as evidence of **level 4** (Hands-on). The Velociraptor artifact's `TempFiles` source tracks `gp.exe` specifically (read in source, `NemesIIS.yaml` line 387). |
| **Technique** | T1068 Exploitation for Privilege Escalation. |
| **In the framework's own folder** | Where ARTEX is the framework: the tool download is indexed by the recording proxy; the escalation command appears in a worker transcript. Where the operator is unknown: not known. |

#### eSentire unlabelled 211-command session

| Part | Holds |
| --- | --- |
| **What the victim sees** | 211 distinct commands in 21 minutes (13:22--13:43 UTC on 2026-12-10): host profiling, token-impersonation tool staged, backdated web shell planted (copied over `default.aspx`), connection strings decrypted with `aspnet_regiis -pd`, database queried in eight rounds (reported, eSentire). `appcmd list vdir /text:physicalPath` to enumerate virtual directories (reported, eSentire). |
| **What caused it** | Operator or agentic framework; eSentire reports "no obvious AOF self-labels" (reported, eSentire). |
| **Why** | Full host exploitation: credential access, persistence, and data theft. |
| **Visible to the victim** | Yes: Sysmon or Security Event process creation, file system, IIS configuration. |
| **Condition and strength** | Published for one specific session. The pace (median 3--7 seconds between commands; 16--30 commands in 3--6 minutes on three hosts) distinguishes it from manual typing but does not definitively identify the framework (reported, eSentire). The Velociraptor artifact grades this at **level 4** or **level 5** depending on the artefacts found. |
| **Technique** | T1059.003; T1552.001; T1005; T1505.003. |
| **In the framework's own folder** | Operator unknown for this session (reported, eSentire). Not known. |

### 2.5 Files written to web roots

#### Web shells

| Part | Holds |
| --- | --- |
| **What the victim sees** | Huntress: `_vti_<6hex>.aspx` in `aspnet_client`, `system_web`, `Config`, `App_Start` subfolders (reported, Huntress). eSentire: `ant.aspx` (AntSword one-liner `<%@ Page Language="Jscript"%><%eval(Request.Item["ant"],"unsafe");%>`), `shell.aspx` (WolF), `svc.aspx` (F-WebShell, 51,450 characters, XOR-encoded commands keyed from User-Agent) (reported, eSentire). Infrawatch: `g<10 hex-digits>.aspx` and `*.q7x`, about 1.5 KB (read in source, Infrawatch IOC table). eSentire: web shell copied over a site's `default.aspx` and backdated (reported, eSentire). |
| **What caused it** | Post-exploitation file writes to establish persistence. Where ARTEX is the framework: Microsoft's Server C used `srv.exe` to write `sh.aspx` under an Office Web Apps web root (reported, Microsoft). |
| **Why** | To maintain access after the initial exploit channel closes or the vulnerability is patched. |
| **Visible to the victim** | Yes: on the file system; Sysmon Event 11 (File Create). |
| **Condition and strength** | Present in hands-on intrusions where persistence is established. Strong. The Velociraptor artifact grades web shells at **level 5** (Active or persistent); the `WebShells` source scans all server-side scripts in IIS site roots with four YARA rules and matches known web-shell names with `KnownWebShellNameRegex`: `^(ant\|nxw3b\|h\|w[0-9a-f]{6,16}\|_vti_[0-9a-f]{6})\.aspx$` (read in source, `NemesIIS.yaml` line 453). Files with altered timestamps are still scanned. |
| **Technique** | T1505.003 Server Software Component: Web Shell. |
| **In the framework's own folder** | Where ARTEX is the framework: the file-write command appears in a worker transcript. Microsoft reports `srv.exe` writing `sh.aspx` on Server C (reported, Microsoft). Where the operator is unknown: not known. |

#### Stager and payload files

| Part | Holds |
| --- | --- |
| **What the victim sees** | Sophos: `certutil` retrieves `finalnimagent.exe`, saved as `iis2.exe` from `132[.]243[.]175[.]158:8008` (reported, Sophos). Infrawatch: `d.exe` (loader), `mrsx.exe` (system-level command runner) (read in source, Infrawatch IOC table). eSentire: `winsvc.exe` dropped via DLL side-load (`WINMM.dll` beside a genuine `zoom.exe`) (reported, eSentire). Huntress: `payload.dat` containing `task.xml`, `project.xml`, `FileEncryptor20.dll` for Sorry ransomware, staged in `C:\ProgramData\DeviceHealth_<ID>\` (reported, Huntress). |
| **What caused it** | Post-exploitation payload delivery and staging. |
| **Why** | To install C2 implants, cryptominers, ransomware, or remote access tools. |
| **Visible to the victim** | Yes: on the file system; Sysmon Event 11. |
| **Condition and strength** | Present in intrusions that progress beyond initial access. Strong as evidence of **level 5**. The Velociraptor artifact's `TempFiles` source tracks `iis2.exe`, `finalnimagent.exe`, masquerading binaries (`svchost.exe`, `conhost.exe`), and others (read in source, `NemesIIS.yaml` lines 387--388). |
| **Technique** | T1105 Ingress Tool Transfer; T1036 Masquerading. |
| **In the framework's own folder** | Where ARTEX is the framework: download commands appear in worker transcripts and the downloads are indexed by the recording proxy. Where the operator is unknown: not known. |

### 2.6 Changes to configuration and modules

#### Machine-key elements in `web.config` and `machine.config`

| Part | Holds |
| --- | --- |
| **What the victim sees** | Explicitly defined `<machineKey validationKey="..." decryptionKey="..." />` elements in `web.config` or `machine.config` (reported, Sophos). These are the target of the harvesting commands. Where keys were already present, the attacker reads them; where none were present, the attacker reads the auto-generated keys from the registry instead. |
| **What caused it** | The application's or server's configuration, not the attacker; but the attacker's read of these values enables persistence. |
| **Why** | The keys sign and decrypt ViewState, so whoever holds them can forge one the server accepts (reported, CSA). |
| **Visible to the victim** | The configuration files are on the file system; Security Event 4663 can audit reads if SACLs are set (reported, CSA citing Microsoft). |
| **Condition and strength** | Machine keys are always present (either explicit or auto-generated). The Velociraptor exposure artifact checks for explicit `machineKey` elements using the regex `<machineKey[^>]*(validationKey\|decryptionKey)\s*=\s*"[0-9A-F]{16,}` and does not return key values (read in source, `NemesIISExposure.yaml` lines 535, 674). |
| **Technique** | T1552.001 Unsecured Credentials: Credentials In Files. |
| **In the framework's own folder** | Machine keys are read, not written, by the attacker; the read commands are covered above. Where ARTEX is the framework: the key values appear in its exploration graph as facts. Where the operator is unknown: not known. |

#### IIS native and managed modules

| Part | Holds |
| --- | --- |
| **What the victim sees** | New entries in `applicationHost.config` `<globalModules>` and `<modules>` sections, or in a site's `web.config`. |
| **What caused it** | An attacker installing a persistent IIS module for backdoor access. |
| **Why** | A native or managed module runs on every request to the site, providing persistent code execution without a file in the web root. |
| **Visible to the victim** | Yes: in `applicationHost.config` and `web.config`; Sysmon Event 7 (Image Loaded) for DLLs. |
| **Condition and strength** | Not confirmed in NemesIIS vendor reports; inferred from T1505.004 (IIS Components). The Velociraptor artifact's `IISModules` source checks for unsigned native and managed modules and self-registering assemblies (`PreApplicationStartMethodAttribute`, `DynamicModuleUtility.RegisterModule`); an unsigned DLL created after `DateAfter` is High confidence, graded at **level 5** (read in source, `NemesIIS.yaml`, `IISModules` and `BinDllYara` sources). |
| **Technique** | T1505.004 Server Software Component: IIS Components. |
| **In the framework's own folder** | Not confirmed in NemesIIS vendor reports for any framework. Not known. |

### 2.7 Accounts, tasks and services

#### Local account creation

| Part | Holds |
| --- | --- |
| **What the victim sees** | Security Events 4720 (account created), 4722, 4724, 4728, 4732, 4738, 4756 (group membership changes). The Velociraptor artifact matches account names `svc_iis`, `svc32`, `nmsadm`, `NmsRna`, `MicrosoftEdgeUpdateTask[0-9a-f]{4}`, `WinWatchdog`, `WinComponent`, `WinUpdate`, `ZV7HqjIjz5` (read in source, `NemesIIS.yaml` lines 539--540). |
| **What caused it** | Post-exploitation account creation for persistence. |
| **Why** | To keep a way in that depends neither on the flaw nor on a file in a web root (inferred from the account names the artifact lists beside its persistence patterns). |
| **Visible to the victim** | Yes: Security event log. |
| **Condition and strength** | Present in intrusions that establish persistence through local accounts. The Velociraptor artifact grades these at **level 5** (read in source, `NemesIIS.yaml`, `AccountsAndPersistence` source). |
| **Technique** | T1136.001 Create Account: Local Account. |
| **In the framework's own folder** | Where ARTEX is the framework: the creation commands appear in worker transcripts. Where the operator is unknown: not known. |

#### Scheduled tasks

| Part | Holds |
| --- | --- |
| **What the victim sees** | eSentire: `schtasks /create /tn WinWatchdog /tr C:\ProgramData\winsvc.exe /sc minute /mo 5 /f` on a host exploited by the ARTEX panel (reported, eSentire). Microsoft: NemesIIS Autohunt worm creates SYSTEM scheduled tasks `WinDefUpd` (every 30 minutes) and `WinDefUpdBoot` (at logon) (reported, Microsoft). eSentire: EtherSnake persistence via scheduled task masquerading as Microsoft Edge update (reported, eSentire). Huntress: Sorry ransomware staged via scheduled task `DeviceHealth_<ID>` running MSBuild as SYSTEM (reported, Huntress). Huntress: possible Pikabot scheduled task `UpdateIntegrity` (reported, Huntress). |
| **What caused it** | Post-exploitation persistence mechanisms. |
| **Why** | To run a payload again at an interval, at logon or after a restart: the task of eSentire's case runs `winsvc.exe` every five minutes, and those of the Autohunt worm every 30 minutes and at logon (reported, eSentire; reported, Microsoft). |
| **Visible to the victim** | Yes: Security Event 4698 (scheduled task created); System Event 7045 (service installed); Sysmon Event 1. |
| **Condition and strength** | Present in intrusions that establish persistence. Strong. The Velociraptor artifact's `AccountsAndPersistence` source matches `PersistenceRegex` including staging folders, LOLBins, and known paths, graded at **level 5** (read in source, `NemesIIS.yaml` lines 542--544). |
| **Technique** | T1053.005 Scheduled Task/Job: Scheduled Task. |
| **In the framework's own folder** | Where ARTEX is the framework: the creation commands appear in worker transcripts. Where the operator is unknown: not known. |

### 2.8 Outbound connections

#### C2 and exfiltration connections

| Part | Holds |
| --- | --- |
| **What the victim sees** | eSentire: Cobalt Strike beacon at `38.33.137[.]165` (AS 398993) (reported, eSentire). eSentire: FleetAgent V8 RAT C2 at `179.43.175[.]22` (reported, eSentire). Sophos: stager download from `132[.]243[.]175[.]158:8008` (reported, Sophos). Huntress: Sorry ransomware beacon to `198.211.104[.]54` (reported, Huntress). Huntress: XMRig miner connecting to SupportXMR pool (reported, eSentire; reported, Huntress). Microsoft: NemesIIS Autohunt worm reporting to `x.trustx[.]cc/iispost.php` with user agent `autohunt/1.0` (reported, Microsoft). |
| **What caused it** | Post-exploitation C2 implants, ransomware beacons, and cryptominer pool connections. |
| **Why** | To control the server once the request that opened it is no longer needed, to mine, or to report to the operator before encrypting (inferred from what each publisher says the payload is). |
| **Visible to the victim** | Yes: network logs, firewall logs, Sysmon Event 3 (Network Connection). |
| **Condition and strength** | Present when C2 or payload connections are established. Strong as evidence of **level 5** (Active or persistent). The Velociraptor artifact's `Network` source matches live connections to reported C2 addresses including `179.43.175.22`, `179.43.140.215`, `38.33.137.165`, `132.243.175.158`, `198.211.104.54` (read in source, `NemesIIS.yaml` line 433). |
| **Technique** | T1071 Application Layer Protocol; T1095 Non-Application Layer Protocol. |
| **In the framework's own folder** | C2 connections are established by deployed payloads, not by ARTEX's proxy. Where ARTEX is the framework: the initial tool download is indexed by the recording proxy; the C2 addresses themselves are not in ARTEX's records. Where the operator is unknown: not known. |

#### Machine-key exfiltration over HTTP

| Part | Holds |
| --- | --- |
| **What the victim sees** | eSentire: in one instance, VB code read ASP.NET key material and wrote it into the HTTP response, visible in IIS logs as response bytes (reported, eSentire). Rapid7 found a full machine key in a command output file (reported, CSA citing Rapid7). |
| **What caused it** | The injected code or a later stager extracting machine keys through the HTTP response body. |
| **Why** | To capture machine keys for later use in forged ViewState attacks. |
| **Visible to the victim** | Yes: in `sc-bytes` of IIS W3C logs (the response size); in network logs. |
| **Condition and strength** | Present when the attacker exfiltrates keys through the HTTP channel. The Velociraptor artifact's `PayloadRules` `KeyTheft` action matches this in the injected payload (read in source, `NemesIIS.yaml` line 521). The `NemesIISLogs` source returns `ScBytes` for every exploit request, showing how much data was returned (read in source, `NemesIIS.yaml` lines 296--321). Strong as evidence of **level 4**. |
| **Technique** | T1048 Exfiltration Over Alternative Protocol (over the same HTTP channel). |
| **In the framework's own folder** | Where ARTEX is the framework: HTTP exfiltration passes through the recording proxy. Where the operator is unknown: not known. |

## Part 3. What outlasts the fix

### Stolen machine key accepted after patching

| Part | Holds |
| --- | --- |
| **What the victim sees** | A forged ViewState payload signed with the stolen validation and decryption keys is accepted by the patched server, executing code without re-exploiting NemesIIS (reported, Sophos; reported, CSA). The .NET Framework update fixes the code-injection flaw but does not rotate machine keys (reported, CSA; reported, Microsoft). |
| **What caused it** | The ViewState deserialisation mechanism trusts any payload signed with the server's machine key, regardless of how the key was obtained. |
| **Why** | Machine keys do not change when the patch is applied; a stolen key remains valid until manually rotated. |
| **Visible to the victim** | Partially. A forged ViewState with the correct (stolen, unrotated) key produces no log event (read in source, `NemesIIS.yaml` line 196: "A forged ViewState with the correct leaked key does NOT log this"). After key rotation, attempts with the old key produce Application Event 1316 (reported, CSA; reported, Huntress). |
| **Condition and strength** | Active until keys are rotated. Strong: CSA's core finding is that "stolen machine keys survive the .NET Framework update" (reported, CSA). Servers released from isolation before patching were compromised again within 5 to 15 minutes (reported, Huntress; reported, CSA). |
| **Technique** | T1550 Use Alternate Authentication Material. |
| **In the framework's own folder** | Where ARTEX is the framework: a forged ViewState request passes through the recording proxy. Where the operator is unknown: not known. |
| **What the server does not record** | A forged ViewState with the correct stolen key is indistinguishable from a legitimate request in every log. No IIS log field, event log, or file-system artefact distinguishes it. Only after key rotation does the validation failure appear in Event 1316 (reported, CSA). |

## Part 4. The operator's panel and infrastructure

This section records only what the publishers print of the operator's side.

| Artefact | Detail | Publisher |
| --- | --- | --- |
| ARTEX panel | Self-signed TLS certificate with CN `artex-panel`, issued 2026-12-02, at `179.43.140[.]215` (AS 51852 Private Layer INC) | eSentire (reported) |
| Staging server | Open directory exposing the web-shell register and access keys | Infrawatch (reported) |
| Working language | Notes in the register written partly in Chinese; Infrawatch does not state nationality or government affiliation | Infrawatch (reported) |
| Intent numbering | Tasks numbered from 3726 to 4654 across 928 intents in under 13 hours | Infrawatch (reported) |
| Autohunt C2 | `x.trustx[.]cc/iispost.php`, user agent `autohunt/1.0` | Microsoft (reported) |
| IP ranges | Autohunt retrieves country-specific IP ranges from IPdeny | Microsoft (reported) |

## Part 5. What cannot be traced back

### Observables the reports print that no mechanism in the source explains

| Observable | Why |
| --- | --- |
| Which exploit variant (of Infrawatch's 23) was used for a given server | No published source maps variant numbers to specific exploit payloads |
| How ARTEX obtained the NemesIIS exploit | Infrawatch reports the actor downloaded public PoC code then built 23 variants (reported, Infrawatch); no source explains the adaptation process |
| ARTEX's share of total NemesIIS exploitation volume | No source quantifies it |
| The specific CloudWatch search terms in ARTEX-driven post-exploitation | No NemesIIS-specific skill or prompt in the examined checkouts prescribes cloud log searching; these are planner or model decisions (see ARTEX `trace-back.md` Part 4) |
| Lateral-movement chains from the compromised IIS server | Domain discovery is documented (eSentire: `net group "Domain Admins" /domain`, SYSVOL `cpassword` search; Microsoft Server B: IPC, NETLOGON, SYSVOL share access) but no published source gives a full lateral-movement chain with specific pivot commands |
| Exfiltration encoding or protocol for bulk data beyond the HTTP response body | Not detailed by any publisher |
| Competing cryptominers and their attribution | Huntress reports multiple miner campaigns fighting over the same servers (reported, Huntress); no source attributes them to specific frameworks |

### Mechanisms in the ARTEX source that no NemesIIS report shows on a victim

| Mechanism | Where in source |
| --- | --- |
| The noise governor's pacing profiles applied to NemesIIS exploitation | `egress/egress.go` (read in source, BaaRai/ARTEX at e9d4217); no NemesIIS report describes metronomic pacing of post-exploitation commands |
| The guard's deny rules blocking destructive commands during NemesIIS post-exploitation | `intercept/bench_test.go` (read in source); no report describes blocked commands in this campaign |
| The `edr-bypass-re` skill | `skills/edr-bypass-re/SKILL.md` (read in source); no NemesIIS report shows it used |
| `ARTEX_TARGET_USER_AGENT` overriding user agents | `egress/egress.go:72` (read in source); no report shows it used in this campaign |

## Not confirmed

- Application Event ID 4009 paired with 1316: reported by Field Effect, whose
  page was not read (host refused). Kept as not confirmed.
- SOCRadar figures (532 servers, 25,405 endpoints, hidden loaders): page not
  read (host refused).
- Corelight user agents: page not read (host refused).
- CISA KEV details: page returned access denied; KEV addition confirmed through
  CSA and Huntress.
- Whether the NemesIIS Autohunt worm uses ARTEX or is a separate tool: Microsoft
  describes it as a self-propagating worm but does not attribute it to ARTEX
  (reported, Microsoft).
- Bitdefender "100 of 655" and "96 high-confidence ARTEX" figures: cited through
  CSA, not read on the Bitdefender page directly.

## Sources

| # | Source | Read in full | Reference |
| --- | --- | --- | --- |
| 1 | Microsoft Threat Intelligence (2 blog posts, 2026-12-11) | Yes | `https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/` and `https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/` |
| 2 | Sophos X-Ops | Yes | `https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys` |
| 3 | Huntress | Yes | `https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet` |
| 4 | eSentire TRU | Yes | `https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity` |
| 5 | Infrawatch | Yes | `https://infrawatch.com/blog/artex-us-government-servers-nemesiis` |
| 6 | Cloud Security Alliance (2026-12-14) | Yes | `https://labs.cloudsecurityalliance.org/research/csa-research-note-nemesiis-machine-key-persistence-20261214/` |
| 7 | Rapid7 | Yes | `https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/` |
| 8 | Arctic Wolf | Yes | `https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/` |
| 9 | Vectra AI | Yes | `https://www.vectra.ai/blog/nemesiis-artex-ran-full-attack-chains-hours-after-the-first-exploit` |
| 10 | Elastic Security Labs | Yes | `https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection` |
| 11 | OffSeq (GitHub README) | Yes | `https://github.com/offseq/nemesiis-check` |
| 12 | BLuef0x27 (GitHub README) | Yes | `https://github.com/BLuef0x27/nemesiis-detection-kit` |
| 13 | Infrawatch IOC table | Yes | (inline in the blog post) |
| 14 | BaaRai/ARTEX at e9d4217 | Yes (read as data) | Repository |
| 15 | `Velocidex/velociraptor-docs` at `ca9e95f`, `NemesIIS.yaml` (2,459 lines) | Yes | `content/exchange/artifacts/NemesIIS.yaml` |
| 16 | `Velocidex/velociraptor-docs` at `ca9e95f`, `NemesIISExposure.yaml` (724 lines) | Yes | `content/exchange/artifacts/NemesIISExposure.yaml` |
| 17 | ARTEX `trace-back.md` | Yes | `docs/research/artex/trace-back.md` |
| 18 | CISA | No (access denied) | `https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching` |
| 19 | MSRC | No (JS-rendered SPA) | `https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748` |
