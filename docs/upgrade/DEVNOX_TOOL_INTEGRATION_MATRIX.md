# DEVNOX HUNTER — Tool Integration Matrix

Date: 2026-11-22. Scope: the fourteen registered advanced tools, with a deep
checklist for the seven tools named in the completion programme (Hydra,
Masscan, Metasploit, Sliver, Empire, Starkiller, RouterSploit).

Status vocabulary used in this document:

- **MET** — implemented and exercised by an executed automated test.
- **PARTIAL** — implemented, but a stated sub-part is missing or narrower.
- **NOT IMPLEMENTED** — deliberately absent (policy) or not yet built.
- **NOT TESTED** — implemented, but never run against the real binary/service.
- **BLOCKED BY DEPENDENCY** — cannot be tested on this host (no Docker, no
  binaries, no live service).
- **FAILED** — a claim was tested and failed.

Capability-state vocabulary returned by the API (distinct from the matrix
vocabulary above) is the required one: `ready`, `requires_configuration`,
`requires_authorization`, `requires_privilege`, `disabled`, `unsupported`,
`blocked_by_policy`.

Environment for every test claim below: Windows 11 + Git Bash, Go 1.26.10,
PostgreSQL reachable over `ARTEX_PG_DSN`. There is no Docker daemon and none
of hydra / masscan / msfconsole / sliver-client / empire-server / rsf / kr /
nuclei / testssl.sh / ghidra is installed on this host. Real-binary rows are
therefore **NOT TESTED — DEPENDENCY UNAVAILABLE** and are evidence-labelled
everywhere.

---

## 1. Central model

Single source of truth: `advtool/registry.go` (`tools` slice, 14 entries).
Each tool declares id, category, vendor, pinned version, binary, environment
binary override, image default paths, version probe, asset directories,
allow-listed config fields and typed operations.

Execution is one pipeline for all of them:

1. `advtool.Plan` (`advtool/plan.go`) turns the typed input into an `Invocation`
   (argv, env, parser id, artifact path, target).
2. `Runner.Run` (`advtool/run.go:107`) enforces enabled → agent policy →
   authorization → privilege → asset readiness, applies the operation timeout,
   resolves the real executable and runs it through `exec.CommandContext`
   with bounded stdout/stderr (`boundedBuffer`), redaction and a 5 s wait-delay.
3. `PerformAdvancedRun` (`server/advanced_tools.go:318`) is the single
   run→finish lifecycle shared by dashboard, agent and campaign; it applies the
   runtime run gate (concurrency semaphore + minimum start interval) and retry
   policy.
4. Results are persisted to `tool_runs` (migration `0013_advanced_tools.sql`):
   who/when/status/command/parser/target/summary/observations/exit code/duration/
   error/note. Run text is bounded and redacted before persistence.

Capability catalog: `advtool/DescribeTool` (`advtool/capability.go:176`)
derives, per operation, the adapter that actually runs it, whether it is
implemented, its unit-test level, and its current state plus a human reason.
`SummarizeCapabilities` counts states per tool. The catalog is served by
`GET /api/advanced-tools/capabilities` and embedded in the tools list/get/health
payloads; the Advanced Tools page renders the state and detail inline and the
run dialog refuses deterministically-unrunnable operations before dispatch.

Adapter kinds (`advtool/capability.go:17`):

- `exec` — typed planner → subprocess through the Runner (12 operations).
- `native` — in-process implementation, no subprocess (11 operations).
- `probe` — installed-binary version/status probe (4 operations).
- `delegated` — the existing dependency-scan pipeline (1 operation).

Unimplemented capabilities are declared, not hidden: `deferredCapabilities`
lists them with a reason and the API reports `state: unsupported`. The agent
tool cannot dispatch dashboard-only operations (`AgentAllowed:false`), is
rejected at the runner and again at admission.

## 2. All fourteen tools

| Tool | Operations | Adapter(s) | Gate | Unit tests | Real binary |
| --- | --- | --- | --- | --- | --- |
| Nuclei Templates | `scan`, `list` | exec, native | network + task gate; local inventory | planner/parser | NOT TESTED |
| OSV-Scanner | `scan` | delegated | local; existing dependency pipeline | pipeline tests | NOT TESTED |
| SecLists | `list`, `wordlist` | native | local | inventory/path | N/A (data set) |
| Kiterunner | `brute` | exec | network + task gate | planner/parser | NOT TESTED |
| jwt_tool | `decode`, `crack` | native, exec | token (offline) | decode/crack | NOT TESTED |
| testssl.sh | `scan` | exec | network + task gate | planner/parser | NOT TESTED |
| Masscan | `scan` | exec | network + task gate + raw sockets | planner/parser/privilege | NOT TESTED |
| Hydra | `attack` | exec | network + task gate + explicit authorization + dashboard-only | planner/parser/redaction | NOT TESTED |
| Ghidra | `analyze` | exec | local (task workspace) | planner/parser | NOT TESTED |
| Metasploit | `version`, `search`, `module_info` | probe, exec | status only; no target traffic | search/module_info | NOT TESTED |
| RouterSploit | `version`, `search`, `module_info` | probe, exec | status only; no target traffic | search/module_info | NOT TESTED |
| Sliver | `version`, `config_status` | probe, native | local config presence | config status | NOT TESTED |
| Empire | `version`, `api_status`, `health`, `listeners`, `modules` | probe, native | operator-configured REST URL; read-only | REST client fixtures | NOT TESTED |
| Starkiller | `status`, `empire_sync` | native | static bundle + Empire REST metadata | bundle/status/sync | NOT TESTED |

`blocked_by_policy` is in the state vocabulary but is currently produced only
where a policy refusal is structurally reachable; the implemented refusals use
`requires_authorization`, `requires_privilege`, `requires_configuration` and
`unsupported`, which is what the UI displays today.

## 3. Deep checklist — the seven required tools

Legend for each table: **MET / PARTIAL / NOT IMPLEMENTED / NOT TESTED**.

### 3.1 Hydra

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:335-365` (`hydra`, `ARTEX_HYDRA_BIN`, `/usr/bin/hydra`, `/usr/local/bin/hydra`); `Resolve` (`advtool/resolve.go`) probes PATH/config/image defaults | MET (unit) |
| Version | Version probe via `hydra -h` + `VersionArgs` (`registry.go:340`) | MET (unit) |
| Config | Allow-listed `binary_path`; UI config form; API `PUT /api/advanced-tools/{tool}` | MET |
| Dependency | No external service; wordlists resolved from workspace or SecLists | MET |
| Health | `GET /api/advanced-tools/{tool}/health` reports resolved binary and per-tool state | MET |
| Capability discovery | `attack` → `exec`, state transitions per config/authorization/privilege | MET |
| Typed adapter | Fixed service allow-list, typed port/userlist/passlist validation (`advtool/input.go:332-368`) | MET (unit) |
| Timeout | 10-minute operation timeout, runtime override `DEVNOX_TOOL_TIMEOUT_SECONDS` | MET (unit) |
| Cancel | Context cancellation → `cancelled`; API `POST …/runs/{run}/cancel` | MET (unit) |
| Parse/normalize | Parser `hydra`, only username/service/host kept; password replaced with `[redacted]` (`advtool/parse.go:306-329`) | MET (unit) |
| Error classification | `failed` / `cancelled` / `rejected`; tolerant parser treats non-zero exit as a completed scan with no hit | MET (unit) |
| Evidence/audit | `tool_runs` row with masked command and redacted stdout | MET (code path; not exercised with real output) |
| Authorization | `RequiresAuthorization`, `AgentAllowed:false`; admission rejects without `authorize=true`; runner rejects agent dispatch | MET (server test) |
| API | Run via `POST /api/advanced-tools/hydra/run` and task variant; history/cancel endpoints | MET (server test) |
| UI | Run dialog requires the authorization tick; blocked badge when not ready | MET (static gates; browser E2E not run against live stack) |
| Real tool test | Host has no hydra and no service to test against | NOT TESTED — DEPENDENCY UNAVAILABLE |

No credential theft: only successful-attempt metadata is stored; the password
value is discarded by the parser before persistence.

### 3.2 Masscan

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:301-333`; `ARTEX_MASSCAN_BIN` | MET (unit) |
| Version | `masscan --version` probe | MET (unit) |
| Config | `binary_path` allow-listed | MET |
| Dependency | Requires `CAP_NET_RAW`/root; `hasRawSockets()` (`advtool/run.go:266`) | MET (code) |
| Health | Reports `requires_privilege` detail when sockets are unavailable | MET (unit) |
| Capability discovery | `scan` → `exec`; refused with `privilege_required` before process start | MET (unit) |
| Typed adapter | Target IPv4/CIDR, port list, rate 100–10000 validated (`registry.go:312-326`) | MET (unit) |
| Timeout | 10-minute timeout | MET (unit) |
| Cancel | Context cancellation | MET (unit) |
| Parse/normalize | XML parser → host/port observations (`advtool/parse.go:212-262`), capped | MET (unit) |
| Error classification | Privilege refusal is `rejected` with the exact reason; tool failure `failed` | MET (unit) |
| Evidence/audit | `tool_runs` observations, no automatic asset promotion | MET (code path) |
| API/UI | Standard run/history/cancel paths; capability row shows privilege reason inline | MET |
| Real tool test | Not installable/usable on this host (no raw sockets, no binary, no Docker) | NOT TESTED — DEPENDENCY UNAVAILABLE |

### 3.3 Metasploit Framework

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:393-419`; rapid7 channel note; `ARTEX_MSFCONSOLE_BIN` | MET (unit) |
| Version | `version` probe (`msfconsole --version`) | MET (unit) |
| Config | `binary_path` allow-listed | MET |
| Capability discovery | `version`→probe, `search`/`module_info`→exec, `exploit`→`unsupported` with policy reason | MET |
| Module discovery | `search` operation with typed query validation (`input.go`), parser (`parse.go`) | MET (unit) |
| Module metadata / compatibility | `module_info` returns name, platform, rank, **check support**, options, targets, references; parser sets `check_supported` and `option_count` (`parse.go:562-569`, tested at `advtool_test.go:287-294`) | MET (unit) |
| Module execution / `check` dispatch | Not dispatched: the installed non-interactive path executes a module; exposing it would cross the no-automatic-exploitation boundary | NOT IMPLEMENTED (policy) |
| Typed adapter | Module path allow-listed characters; nothing executed by `module_info` | MET (unit) |
| Timeout / cancel | 3-minute metadata timeout; context cancellation | MET (unit) |
| Error classification | `rejected` for unknown module; `failed` for console errors | MET (unit) |
| Evidence/audit | Metadata stored as observations in `tool_runs` | MET (code path) |
| API/UI | Operations runnable from the Advanced Tools dialog; summary and observations rendered in run detail | MET (no dedicated module-browser view) |
| Real tool test | No msfconsole, no Docker on host | NOT TESTED — DEPENDENCY UNAVAILABLE |

"Module browser" is delivered as typed `search` + `module_info` operations with
a UI that renders structured results; there is no separate tree-style browser
page. This is a deliberate scope call, recorded as PARTIAL for that sub-item.

### 3.4 Sliver

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:449-470`; `ARTEX_SLIVER_BIN` | MET (unit) |
| Version | `sliver-client version` probe | MET (unit) |
| Config | `binary_path`, `config_dir` allow-listed | MET |
| Server/client distinction | Client only; server is intentionally never bundled or started (deferred `server_start`, `implant_generate`, `session`) | NOT IMPLEMENTED (policy) |
| Connection config status | `config_status` reports directory source, presence and profile names/sizes; contents never read (`run.go:545-579`) | MET (unit) |
| Auth validation | Not exposed: connecting to a server would require session handling, which is out of scope | NOT IMPLEMENTED (policy) |
| Session visibility | Not exposed (policy) | NOT IMPLEMENTED (policy) |
| Typed adapter | Native operation, no subprocess for config status; probe for version | MET (unit) |
| Timeout / cancel | 30-second operations | MET (unit) |
| Error classification | Unreadable directory → completed with `present:false` and note | MET (unit) |
| Evidence/audit | Profile names/sizes only; secrets never read | MET (code path) |
| API/UI | Standard catalog/run paths; deferred operations visible as unsupported | MET |
| Real tool test | No sliver client/server on host | NOT TESTED — DEPENDENCY UNAVAILABLE |

The accepted spec is satisfied in the read-only interpretation: server/client
detection (client presence and server independence) and auth validation are not
implemented because session/auth against a C2 server is explicitly out of the
allowed scope. This is a policy limitation, not an integration defect, and it is
visible in the UI as `unsupported`.

### 3.5 PowerShell Empire

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:472-499`; `ARTEX_EMPIRE_BIN` | MET (unit) |
| Version | `version` probe | MET (unit) |
| Config | `binary_path`, `api_url` allow-listed | MET |
| Health/auth API | `health` probes `/api/v2/healthz` and, with credentials, verifies login; token discarded (`advtool/empire.go:287-337`) | MET (tests with `httptest`) |
| REST client | `/token`, `/api/v2/healthz`, `/api/v2/listeners/`, `/api/v2/modules/`; 45 s client timeout, 4 MiB body cap, **redirects refused** (`empire.go:91-96`) | MET (fixture tests) |
| Env-only credentials | `ARTEX_EMPIRE_USER`/`ARTEX_EMPIRE_PASSWORD` captured at startup before `ScrubSecretEnv`; never stored/returned/logged (`server/advanced_tools.go:104-110`, `server/env_scrub.go`) | MET (server test) |
| Listener metadata | id/name/template/enabled/host only; options never decoded | MET (fixture test) |
| Module metadata | id/name/enabled/authors/language/technique/tactic flags; options never decoded | MET (fixture test) |
| Typed adapter | Native operations; `requires_configuration` until `api_url` (and credentials for authenticated reads) are set | MET |
| Timeout / cancel | 30–60 s operations; caller context mapped to `cancelled`/timeout distinctly (`empire.go:221-233`) | MET (unit) |
| Error classification | 401/403 → auth error; non-2xx → HTTP status error; transport → failed/cancelled | MET (fixture test) |
| Evidence/audit | `tool_runs` summary + observations; no token, no option values | MET |
| API/UI | `health`, `api_status`, `listeners`, `modules` runnable; Starkiller inherits `api_url` | MET |
| Real tool test | No Empire server; no REST endpoint | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Egress | The REST client targets only the operator-configured URL and refuses redirects, but is **not** routed through the tool proxy setting | PARTIAL (residual gap) |

### 3.6 Starkiller

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:501-523`; static bundle at `dist_dir` | MET (unit) |
| Status/version | `status` reads the bundle and `package.json` (`run.go:616-639`) | MET (unit) |
| Real Empire integration | `empire_sync` authenticates to the operator's Empire API and reports listener/module counts and sample names through the same read-only client (`empire.go:422-460`); no fake standalone backend | MET (fixture test) |
| Serving | Authenticated static handler under `/starkiller/` with one-time ticket + session cookie (`server/advanced_tools.go:929-1045`) | MET (server test) |
| Config | `dist_dir`; inherits Empire `api_url` (`advancedConfig`, `advanced_tools.go:112-124`) | MET |
| Timeout / cancel | 30–60 s | MET (unit) |
| Error classification | Auth/HTTP/transport mapped as Empire | MET (fixture test) |
| Evidence/audit | Summary only; no option values, no token | MET |
| API/UI | `GET /api/advanced-tools/starkiller/launch` mints the ticket; UI links to the served GUI | MET (server test) |
| Real tool test | No built Starkiller bundle or Empire server on host | NOT TESTED — DEPENDENCY UNAVAILABLE |

### 3.7 RouterSploit

| Requirement | Evidence | Status |
| --- | --- | --- |
| Install/detect | `registry.go:421-447`; venv launcher note | MET (unit) |
| Version | `version` probe (`--artex-version` + VERSION file) | MET (unit) |
| Config | `binary_path` allow-listed | MET |
| Device/service identification | `search` matches module path/name/description/devices and returns the named target devices | MET (unit) |
| Module discovery | `search` (read-only inventory) | MET (unit) |
| Module metadata / normalization | `module_info` returns name, description, devices, authors, references, option **names** (`parse.go`; `advtool_test.go:335-353`) | MET (unit) |
| Module check | Reported `unsupported` with the CLI reason: non-interactive `rsf` always executes the module, so a read-only check cannot be dispatched | NOT IMPLEMENTED (documented unsupported) |
| Typed adapter | Module path character allow-list; nothing executed or sent | MET (unit) |
| Timeout / cancel | 3-minute metadata timeout | MET (unit) |
| Error classification | `rejected` invalid module; `failed` console error | MET (unit) |
| Evidence/audit | Observations in `tool_runs` | MET (code path) |
| API/UI | Standard run/history paths; unsupported state visible | MET |
| Real tool test | No `rsf` install | NOT TESTED — DEPENDENCY UNAVAILABLE |

The required "module check" is intentionally not fabricated: the installed CLI
has no read-only non-interactive mode. The framework reports the limitation in
the capability catalog instead of presenting a status probe as a check.

## 4. Cross-tool guarantees

- Default enablement: all fourteen tools enabled, meaning discoverable and
  configurable — never "automatically exploit".
- Scanner output is an observation. Nothing in `advtool` creates a finding; the
  operator or the agent must promote it through the existing finding pipeline.
- Every run persists a bounded, redacted history row; no request bodies,
  tokens or passwords are stored.
- The agent cannot dispatch Hydra, and cannot bypass authorization or the task
  target gate for any network operation.
- `DEVNOX_TOOL_EXECUTION=false` blocks every dispatch before planning;
  `DEVNOX_<TOOL>_ENABLED` overrides the stored dashboard setting.

## 5. Summary

| Tool | Integration status | Real-tool verification |
| --- | --- | --- |
| Hydra | MET (authorized, dashboard-only, redacted) | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Masscan | MET (with honest privilege refusal) | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Metasploit | PARTIAL: metadata/compatibility MET; execution/`check` NOT IMPLEMENTED by policy; module browser PARTIAL | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Sliver | PARTIAL: client version/config MET; server/session/auth NOT IMPLEMENTED by policy | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Empire | MET (read-only REST); egress PARTIAL | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Starkiller | MET (real Empire metadata sync; static GUI serving) | NOT TESTED — DEPENDENCY UNAVAILABLE |
| RouterSploit | PARTIAL: discovery/metadata MET; module check NOT IMPLEMENTED (CLI limitation, surfaced) | NOT TESTED — DEPENDENCY UNAVAILABLE |

No tool claims "fully integrated" on the strength of a status check: the API
reports implemented/unsupported, the adapter kind, the unit-test level and the
current readiness reason separately.
