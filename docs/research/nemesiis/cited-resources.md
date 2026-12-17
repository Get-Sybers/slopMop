# NemesIIS: cited resources

A log of the sources that `injected-code.md` and the entry on injected code in `trace-back.md`
cite. Each entry says what the source is, where it stands and how to tell that a copy is the one
that was read; a source is added at the end when a document first cites it, and an entry keeps
its number. The text of a publisher's page is the publisher's and is not kept in this
repository, as `../artex/exaforce-source.md` sets out for its page: a page is kept as its
address, the day it was read and the SHA-256 of the HTML the address returned. A repository is
kept as its address and the commit that was read.

## 1. Searchlight Cyber: "NemesIIS: The Path to RCE in Microsoft IIS"

**Publisher:** Searchlight Cyber; the author is Adam Kues.
**Date:** 2026-12-09.
**URL:** `https://www.slcyber.io/research/nemesiis-writeup`
**Standing:** reported (Searchlight Cyber; read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `8ccd566a5284db96cbf3e992766766a36e619e5e1a603059628921f9fa4d51b3` (687,703 bytes)

The finder's own account of CVE-2026-142748: the three flaws it chains and the lines of the
code a request injects. `injected-code.md`, section 1, draws on it.

---

## 2. VulnCheck: "CVE-2026-142748: Microsoft .NET Framework RCE Analysis"

**Publisher:** VulnCheck.
**Date:** 2026-12-08.
**URL:** `https://www.vulncheck.com/blog/cve-2026-142748-nemesiis`
**Standing:** reported (VulnCheck; read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `e824218e9293d64dec88f7d69b0f9c400b561273882ae1aec22e92bb2b92273d` (293,046 bytes)

A root-cause analysis with counts of exposed hosts, the conditions the flaw needs, a request
for a page of the site itself, and network rules.

---

## 3. SANS Internet Storm Center: "NemesIIS Exploits Using Cmd-X Headers For Command Execution - Moving back to Infocon \"Green\""

**Publisher:** SANS Internet Storm Center; the author is Johannes Ullrich. Diary 33616.
**Date:** 2026-12-11.
**URL:** `https://isc.sans.edu/diary/NemesIIS+Exploits+Using+CmdX+Headers+For+Command+Execution+Moving+back+to+Infocon+Green/33616/`
**Standing:** reported (SANS Internet Storm Center; read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `4830ef9a52baf21b889ea10a4e734498f97cff10627b94ba93eb9db1ae82be94` (43,651 bytes)

One captured request whose code runs the command a request header holds, with that header as
it was sent. The page carries the notice of the licence Creative Commons BY-NC-SA 4.0.

---

## 4. Unit 42: "NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS, ASP.NET Actively Exploited"

**Publisher:** Palo Alto Networks, Unit 42.
**Date:** 2026-12-11; the page lists updates to 2026-12-12.
**URL:** `https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/`
**Standing:** reported (Unit 42; read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `afb49cbfd7ad658ed396b373a030c1eb834e0f48d05ccc04dd2c02ebed1df051` (323,163 bytes)

A threat brief on the three vulnerabilities of the cluster, the intrusions Unit 42 observed
and a hunting query that classes injected code by how it runs a command.

---

## 5. Microsoft Security Blog: "Critical ASP.NET and IIS vulnerabilities: Exploitation, mitigation, and Microsoft guidance"

**Publisher:** Microsoft Threat Intelligence.
**Date:** 2026-12-11.
**URL:** `https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/`
**Standing:** reported (Microsoft; the passages cited were read here, and `campaign.md` records the page as read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `70410f8efce44d2bdaecb1bcceb23b53ca582ea653695b1891c630e27aa6d185` (362,617 bytes)

Microsoft's account of exploitation and its mitigation guidance; it prints one redacted
request from an attack on an Exchange server.

---

## 6. Arctic Wolf: "NemesIIS (CVE-2026-142748), Unauthenticated Remote Code Execution in ASP.NET on .NET Framework, Exploited Within Hours of Disclosure"

**Publisher:** Arctic Wolf.
**Date:** 2026-12-09.
**URL:** `https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/`
**Standing:** reported (Arctic Wolf; the passages cited were read here, and `campaign.md` records the page as read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `cdd61218098a50f5e3f1ee2e60a13272422d5f41cf7cfb16cbfe1fde14e73be7` (403,116 bytes)

Observed exploitation and what followed it; it prints injected code that reads the generated
machine keys and names the fields of a request a command is taken from.

---

## 7. Huntress: "Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET"

**Publisher:** Huntress.
**Date:** 2026-12-09.
**URL:** `https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet`
**Standing:** reported (Huntress; the passages cited were read here, and `campaign.md` records the page as read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `eb9c6c7ba6d1ba06743fa4f05b3aa211a985cbf51b4ad30cc1b4105e9c040c6c` (636,061 bytes)

Observed exploitation, the three shapes of request Huntress saw, what a logged path holds and
the rules it wrote for the files of a compiled page.

---

## 8. Rapid7: "NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework"

**Publisher:** Rapid7.
**Date:** 2026-12-09.
**URL:** `https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/`
**Standing:** reported (Rapid7; the passage cited was read here, and `campaign.md` records the page as read in full).
**Retrieved:** 2026-12-17.
**SHA-256:** `70d0deba09aca6eb43e05c7c6825cc2285c0fda61ca44053872ece24fd7633b5` (607,080 bytes)

Observed exploitation; it prints command lines from process telemetry.

---

## 9. dotnet/vblang: repository at `0712f0b`

**Publisher:** .NET Foundation and contributors.
**Date:** 2024-12-17.
**URL:** `https://github.com/dotnet/vblang`
**Standing:** read in source (`dotnet/vblang` at `0712f0b8c91dfba593fc16f846c5821ed5cad2f9`).

The Visual Basic language specification. Read: `spec/lexical-grammar.md`,
`spec/preprocessing-directives.md`, `spec/statements.md`, `spec/type-members.md` and
`spec/expressions.md`, at the lines cited.

---

## 10. microsoft/referencesource: repository at `ec9fa9a`

**Publisher:** Microsoft.
**Date:** 2025-10-15.
**URL:** `https://github.com/microsoft/referencesource`
**Standing:** read in source (`microsoft/referencesource` at `ec9fa9ae770d522a5b5f0607898044b7478574a3`).

The .NET Framework reference source. Read: the files of `System.Web/Compilation`,
`System.Web/Configuration`, `System.Web/Util`, `System.Web/UI`, `mscorlib/system/io` and
`System/compmod/microsoft/visualbasic` that `injected-code.md` and `evidence-formats.md` cite.

---

## 11. dotnet/runtime: repository at `677db20`

**Publisher:** .NET Foundation and contributors.
**Date:** 2026-12-17.
**URL:** `https://github.com/dotnet/runtime`
**Standing:** read in source (`dotnet/runtime` at `677db200d65f45a8a2b2fae1df744bc3b768bbb6`).

The .NET runtime. Read: `UserStringHeap.cs`, `COR20Constants.cs` and `MetadataReader.cs` of
`System.Reflection.Metadata`, and `src/coreclr/inc/corhdr.h`, for where an assembly keeps its
strings and its names.

---

## 12. dinosn/CVE-2026-142748: repository at `6ac2dfe`

**Publisher:** Nicolas Krassas.
**Date:** 2026-12-14.
**URL:** `https://github.com/dinosn/CVE-2026-142748`
**Standing:** read in source (`dinosn/CVE-2026-142748` at `6ac2dfe4b909f708dedc036e5c8e9bddfe3c0c07`).

A public proof of concept that returns a marker and runs nothing else. Read: `poc.py` and
`README.md`, the second for its lab results and what a run leaves on a server.

---

## 13. L33t33L/nemesiis-autohunt: repository at `3d9d007`

**Publisher:** Suleyman Aliyev.
**Date:** 2026-12-15.
**URL:** `https://github.com/L33t33L/nemesiis-autohunt`
**Standing:** read in source (`L33t33L/nemesiis-autohunt` at `3d9d0075ae00333dbc74441b7ae3ec11dfb8654f`).

An analysis of a worm that spreads through the flaw, with what a decoy server recorded of it.
Read: `README.md` and the text files of `artifacts/`; nothing of `samples/` was opened.

---

## 14. Neo23x0/signature-base: repository at `a64d708`

**Publisher:** Florian Roth and X__Junior.
**Date:** 2026-12-10.
**URL:** `https://github.com/Neo23x0/signature-base`
**Standing:** read in source (`Neo23x0/signature-base` at `a64d7083c60480dac8771b5b8ed3f156c193d93c`).

Detection rules. Read: `yara/expl_nemesiis_cve_2026_142748.yar`, in full
(SHA-256 `cf56529c15c1fa08b402d31326dafb47fa995ba10df9922f3917a043570a0b10`).

---

## 15. projectdiscovery/nuclei-templates: repository at `f82874d`

**Publisher:** ProjectDiscovery.
**Date:** 2026-12-17.
**URL:** `https://github.com/projectdiscovery/nuclei-templates`
**Standing:** read in source (`projectdiscovery/nuclei-templates` at `f82874dc42d29d9cef62549904464cec1976b037`).

Scanner templates. Read: `http/cves/2026/CVE-2026-142748.yaml`, in full
(SHA-256 `a81c0569734d8abfa93c22de47badd9dc428d2f51daa2277f8f3e573eee01a93`).

---

## 16. offseq/nemesiis-check: repository at `741792f`

**Publisher:** OffSeq.
**Date:** 2026-12-14.
**URL:** `https://github.com/offseq/nemesiis-check`
**Standing:** read in source (`offseq/nemesiis-check` at `741792f2dda110e614380603fb43951804bd3bd7`).

A checker for the flaw and a hunter for its requests in logs. Read: the log fixtures under
`tests/hunter/fixtures/`, for the headings of an error log and how a refused request stands
in one.

---

## 17. sophoslabs/IoCs: repository at `1ee0431`

**Publisher:** Sophos.
**Date:** 2026-12-14.
**URL:** `https://github.com/sophoslabs/IoCs`
**Standing:** read in source (`sophoslabs/IoCs` at `1ee04312944bb97be6e991126f1966302471159e`).

Indicators Sophos publishes with its reports. Read: `NemesIIS_IOCs_Dec2026.csv`, in full.

---

## 18. BLuef0x27/nemesiis-detection-kit: repository at `42fce30`

**Publisher:** BLuef0x27.
**Date:** 2026-12-16.
**URL:** `https://github.com/BLuef0x27/nemesiis-detection-kit`
**Standing:** read in source (`BLuef0x27/nemesiis-detection-kit` at `42fce3035c1e66e489fffa2eaf2d275288175c9e`).

Detection content and a triage script. Read: `detections/CVE-2026-142748-IOCs.md` and
`tools/nemesiis_host_triage.ps1`.

---

## 19. Velocidex/velociraptor-docs: repository at `ca9e95f`

**Publisher:** Velocidex.
**Date:** as `velociraptor.md` records.
**URL:** `https://github.com/Velocidex/velociraptor-docs`
**Standing:** read in source (`Velocidex/velociraptor-docs` at `ca9e95f`).

The artifact `Windows.Detection.NemesIIS`, `content/exchange/artifacts/NemesIIS.yaml`, which
`velociraptor.md` reports.
