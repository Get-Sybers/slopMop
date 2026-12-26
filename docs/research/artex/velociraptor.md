# ARTEX entries in the Velociraptor Athar Listeners artifact

`trace-back.md` is the document to open first. The Velociraptor artifact exchange file `Generic.Detection.Athar.Listeners.yaml` (commit
`ca9e95f`, `Velocidex/velociraptor-docs`) holds detection rules for internet-facing services.
Between approximately lines 2155 and 2448, it contains entries that identify ARTEX operator
consoles as seen from the network. These mark the operator's infrastructure, not a victim
host.

## ARTEX entries

Each entry is a Sigma-style rule applied to HTTP responses collected by an Athar listener
scan. All are tagged `attack.resource_development`, `attack.t1588.002` and
`category.offensive-tool`.

| Rule title | ID | Author | What it matches | Level |
| --- | --- | --- | --- | --- |
| Agentic Offensive Framework - AntiFox favicon (SHA-256) | `b9e34d85-8c0a-4c74-ace8-42503a16d8a1` | Tomoki Murota | `http.favicon.sha256` = `68e261808e123d7f33675acac8ca66132fcbc4e4c70a11c5b76487736b221c68` | high |
| Agentic Offensive Framework - ARTEX (Basic auth) | `5607d053-741c-4d83-9b38-5b3d48e91f45` | Florian Roth | `http.headers.www-authenticate` matches `(?is)^Basic realm="ARTEX", charset="UTF-8"$` | medium |
| Offensive Tool - ARTEX-CC web interface | `ddf104a8-a623-4d7b-8a08-d30f979f66a4` | `@Syndikalist` | `http.title` matches `(?is)^ARTEX-CC$` AND `http.body` contains `content="ARTEX-CC pentest dashboard"` | high |
| Agentic Offensive Framework - ARTEX frontend files | `a13d3b6f-cf60-4f55-965f-62462cdb8213` | Gameel Ali | SHA-256 of any of 11 specific Next.js CSS chunk files (e.g. `4384baud_6ozc.css`, `33cj8z03rhzhn.css`) | medium |
| Agentic Offensive Framework - ARTEX Access Gateway | `23ab8a2b-8e69-4ea1-96df-cf0b09f0f931` | `@Syndikalist` | HTTP 401 with `www-authenticate` matching `^Basic[[:space:]]+realm="ARTEX Gateway"` OR `server` header matching `(?is)^artex-authd$` | medium |
| Agentic Offensive Framework - LLM-driven console | `899dbe5b-73dd-442f-a20c-ef16c0c50020` | Gameel Ali | `http.body` contains `LLM 驱动的自主渗透测试系统控制台` | high |
| Agentic Offensive Framework - ARTEX family | `0ce69e91-baee-4475-81ee-4b8eca1a6c3b` | Gameel Ali | `http.title` contains any of: `自主渗透测试控制台`, `자율 침투 테스트 콘솔`, `Autonomous Penetration Testing Console`, `Console de teste de penetração autônomo`, `Консоль автономного пентеста`, `自律型ペネトレーションテストコンソール`; OR `http.title` matches `(?is)^ARTEX v2 · Agent Security Workbench$`, `(?is)^ARTEX - Autonomous security assessment console$`, `(?is)^ARTEX - 自律型ペネトレーションテスト管理画面$`, `(?is)^ARTEX - Bảng điều khiển kiểm thử xâm nhập tự động$` | high |
| Agentic Offensive Framework - OPX | `876d83c3-a599-42fe-910c-ba92eadaf833` | Florian Roth | `http.title` contains `运维控制台` AND `http.body` contains `LLM 驱动的自主渗透测试系统控制台` AND `http.title` starts with `OPX` | medium |
| Agentic Offensive Framework - ARTEX redirect page | `19787559-0b38-4e7c-af07-72ab7e2b0d58` | Florian Roth | `http.title` matches `(?is)^artex$` AND `http.body` contains `url=/function/tasks/` | high |
| Agentic Offensive Framework - ARTEX (Basic auth, default realm) | `c58b581c-fe66-4a82-8f23-b03f36b7875d` | Gameel Ali | HTTP 401 with `www-authenticate` matching `(?is)^Basic realm="Restricted", charset="UTF-8"$`, `cache-control` = `no-store`, `content-type` starts with `application/json`, `content-length` = `48` | low |
| Agentic Offensive Framework - ScopeWeaver | `c87c6a06-00af-4945-affd-853952295987` | Florian Roth | `http.title` contains a console string (same as ARTEX family) AND starts with `ScopeWeaver` | high |
| Agentic Offensive Framework - ARTEX stylesheets | `ec6bb4f5-737d-4a20-ad55-7054aa89cb41` | Gameel Ali | `http.body` contains any of 11 specific Next.js CSS paths (e.g. `/_next/static/chunks/4384baud_6ozc.css`) | high |
| Agentic Offensive Framework - ARTEX (Basic auth, default realm) | (see above) | — | (the "Restricted" realm variant for modified deployments) | low |

Related non-ARTEX entries in the same block that name ARTEX forks or family members:

| Rule title | ID | What it matches |
| --- | --- | --- |
| Agentic Offensive Framework - AutoCVE favicon | `206da0e5-28a6-4097-a575-d254d77469c3` | Favicon SHA-256 `a805c431c4208b9bae3a273bc99320ede36aacec4b9f06b57c6a30779bee62b2` |
| Agentic Offensive Framework - AutoCVE | `c5255fbb-590e-4389-a623-430763efd345` | `http.title` matches `(?is)^AutoCVE$` |

These entries identify an operator's ARTEX console from the network. They do not detect
ARTEX activity on a victim host. The eSentire report in `campaign.md` section 3.6 describes
an ARTEX panel at `179.43.140[.]215` serving a self-signed TLS certificate with common name
`artex-panel`. The Athar entries match the same kind of infrastructure by its HTTP response
content.

## Not confirmed

No claim in this file rests on a source that was not read.

## Sources

| # | Source | Read in full | Reference |
| --- | --- | --- | --- |
| 1 | `Generic.Detection.Athar.Listeners.yaml` | Yes (lines 2150--2500) | `Velocidex/velociraptor-docs` commit `ca9e95f`, `content/exchange/artifacts/Generic.Detection.Athar.Listeners.yaml` |
