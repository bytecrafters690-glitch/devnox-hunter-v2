# DEVNOX HUNTER — Full Framework Audit

Date: 2026-11-22. Repository: `<repository root>`.
Method: full read of the Go packages (`advtool`, `server`, `db`, `strategy`,
`verification`, `remediation`, `detection`, `attackgraph`, `agent`, `config`),
the Next.js frontend, and the migration/test history. Every claim below was
checked against code; file:line references are to the working tree.

Classification vocabulary (the eight required buckets):

1. **VERIFIED** — implemented and exercised by an executed test against the
   real component (or documented as fixture-only where noted).
2. **PARTIAL** — implemented but a stated part is missing or narrower.
3. **UI-ONLY** — a control exists without a real backend operation.
4. **API-ONLY** — backend exists, no UI path.
5. **STATUS-ONLY** — binary/version/health detection exists but no real
   operation of the tool.
6. **MISSING** — no implementation.
7. **NOT REAL-TESTED** — implementation exists, never exercised against a real
   binary/service (no Docker or binaries on this host).
8. **KNOWN FAILURE / DEBT** — confirmed defect or documented pre-existing
   failure.

---

## 1. Autonomous engine lifecycle

| Stage | Implementation | Class |
| --- | --- | --- |
| DISCOVER | Agent tools `insert_assets` / `ingest_bbot` / `ingest_scan_output` (`agent/tools_insert.go:678-731`); planner intents (`server/engine.go:923-1063`) | PARTIAL — agent-driven only; the campaign loop never discovers |
| COLLECT INTEL | Findings/assets/tool-runs read into strategy input (`server/strategy.go:53-114`); intel snapshots materialized only via HTTP (`server/intelligence_api.go:89-139`) | PARTIAL — snapshot refresh is API-triggered |
| TARGET PROFILE | `server/advanced_plan.go:27-97`, `advtool/plan.go:19-77` | VERIFIED (deterministic, unit-tested) |
| ATTACK SURFACE | Scope gate `server/execution.go:870-880`; scope tools | VERIFIED for enforcement; discovery is agent/API only |
| ATTACK GRAPH | `attackgraph/*`; strategy snapshot `server/strategy.go:206-229`; refresh `server/intelligence_api.go:148-293` | VERIFIED (unit + API tests); path refresh API-triggered except retest completion (`server/retest_worker.go:282`) |
| OBJECTIVES / STRATEGY | `strategy/strategy.go:28-315`; versioning `server/strategy.go:206-354` | VERIFIED |
| TOOL SELECTION / PLAN | `strategy/strategy.go:564-703`; `advtool/plan.go:310-478`; `server/advanced_plan.go:213-241` | VERIFIED |
| EXECUTE | Campaign `server/execution.go:371-717`; agent `agent/advanced_tool.go:252-271` → `admitAdvancedRun` `server/advanced_tools.go:246-284`; runner `advtool/run.go:104-201` | VERIFIED as dispatch; see lifecycle gaps below |
| PARSE | `advtool/parse.go:23-429` (observations only, capped) | VERIFIED; output never becomes a finding automatically |
| EVIDENCE | `tool_runs` observations; finding tool `agent/tools.go:1452-1500` → `evidence/store.go` → `db/finding_traffic.go:480-558` | VERIFIED for the finding path; no observation→finding promotion |
| REASSESS | `strategy.Reassess` `strategy/strategy.go:415-443`; `server/strategy.go:738-760`; called after every run (`server/advanced_tools.go:355-357`, `server/execution.go:703-709`) | VERIFIED (strategy only; does not refresh intel/paths) |
| VERIFY | `verification/verification.go:340-892`; tool/API only | VERIFIED but **not campaign-dispatched** (MISSING transition) |
| REMEDIATION | `remediation/lifecycle.go`; API only | VERIFIED but **not campaign-dispatched** (MISSING transition) |
| RETEST | Durable worker `server/retest_worker.go:21-311` | VERIFIED (independent scheduler) |
| FINAL REPORT | `report/report.go`; on-demand | VERIFIED but not a campaign terminal event (PARTIAL) |

**Lifecycle gaps (debt):** EXECUTE→PARSE→EVIDENCE feeds only observations; the
campaign loop does not run verification, remediation, retest, detection
evaluation or report generation; intel snapshots and attack paths are not
materialized by the loop; the LLM planner and the campaign loop can dispatch
concurrently for the same task. No second *planner* exists (both use
`strategy.Decide` + `admitAdvancedRun`), so the "one planner / one pipeline"
rule is intact.

## 2. Tool integrations

Central runner: `advtool/run.go`. Agent/campaign exposure: `agent/advanced_tool.go`,
`server/advanced_tools.go`. Persistence: `tool_runs` (`db/migrations/0013`).

| Tool | Current state | Class |
| --- | --- | --- |
| **Hydra** | Typed args + input validation (`advtool/input.go:332-368`), parser with password redaction (`parse.go:306-329`), auth-required, dashboard-only (`AgentAllowed:false`), gate sees only synthesized URL (port not passed) | PARTIAL / NOT REAL-TESTED — no real-binary test; no protocol discovery; no rate/concurrency config |
| **Masscan** | Typed args + XML parser (`parse.go:212-262`), privilege gate (`run.go:131-135`), raw-socket detection (`resolve.go:213-233`), campaign input exists (`strategy/executor.go:528-532`) | PARTIAL / NOT REAL-TESTED — stub-only tests; no asset promotion; no interface/rate config |
| **Metasploit** | `version` + `search` only (`input.go:405-418`); search parser untested (`parse.go:376-417`) | STATUS-ONLY — no module check/run adapter, no parser test |
| **Sliver** | `version` + config-file listing (`run.go:522-556`) | STATUS-ONLY — no API/gRPC client, no session/listener visibility, wrong HomeDir scope for task runs |
| **Empire** | `version` (broken: `--help` fed to version extractor) + `api_status` via `http.DefaultClient` (`run.go:558-591`) | STATUS-ONLY — no REST client; probe bypasses egress policy |
| **Starkiller** | Static GUI asset server with ticket/cookie (`server/advanced_tools.go:748-876`); no Empire connectivity check | PARTIAL — real serving tests exist; no server-side integration with Empire |
| **RouterSploit** | `rsf --artex-version` only (`input.go:92-93`) | STATUS-ONLY — no module discovery or execution adapter |

Cross-cutting tool defects:

1. **Configured binary path is not executed.** `Runner.exec` runs `argv[0]`
   from the planner (`advtool/run.go:291`); `binary_path` / `ARTEX_*_BIN`
   affect health only. KNOWN FAILURE.
2. **No capability/state model.** The required states
   (`available/configured/ready/executing/completed/failed/unsupported/
   requires_configuration/requires_authorization/requires_approval/
   blocked_by_policy`) do not exist; three disjoint vocabularies are used
   (`resolve.go:73-85`, `db/tool_runs.go:13-29`, `advtool/plan.go:106-112`).
   MISSING.
3. **No egress governor on advanced runs** (proxy string only for some tools;
   Empire probe uses `http.DefaultClient`). PARTIAL debt.
4. **No real-tool tests anywhere**; only compiled Go stubs
   (`server/execution_scenarios_test.go:72-122`) and shell stubs. NOT
   REAL-TESTED — dependency unavailable (no Docker, no binaries on host).

## 3. Central configuration

| Requirement | Current | Class |
| --- | --- | --- |
| Env vars | `ARTEX_*` inventory in `.env.example` consumed at call sites; zero `DEVNOX_*` names | PARTIAL |
| Existing config file | `config/config.go:90-182` (`database`, `skill_dir` only) | PARTIAL |
| UI settings | `GET/PUT /api/settings` (`server/server.go:1050-1052`), sealed KV | VERIFIED |
| Per-tool config | `tool_modules.config` JSONB, allow-listed fields (`server/advanced_tools.go:430-479`); only `binary_path`, asset dirs, Sliver `config_dir`, Empire `api_url` | PARTIAL |
| Per-operation config | Only nuclei/kiterunner rate/timeout in op schemas; no persisted timeouts | PARTIAL |
| Execution policy config | Per-campaign limits (`strategy/executor.go:161-219`) editable via API; defaults hardcoded | PARTIAL |
| Global autonomy switches | None (`DEVNOX_AUTONOMOUS_*` etc. absent) | MISSING |
| Startup validation | Only DSN/skill-dir/CORS/trusted-proxies fail fast; optional values degrade silently | PARTIAL |
| Effective-config visibility | None | MISSING |

## 4. UI integration

Real API wiring confirmed for: advanced tools page (catalog, runs, health,
config, run/cancel, Starkiller launch), strategy page, execution campaign
panel, attack-graph explorer, verification history, detection validation page.
No decorative controls or hardcoded statistics were found on those pages.
Gaps:

* **Capability display** does not distinguish installed vs configured vs
  operational vs executed vs verified (no backend model exists).
* **Effective configuration** has no UI.
* **Retests tab uses the legacy findings endpoint** (`retests-tab.tsx:42`)
  instead of `/api/tasks/{id}/retests` — API-ONLY for the D.1 surface.
* **Detection connector form** omits `TimeoutMS`, `MaxPages`, `MaxEvents`,
  `MinIntervalMS` (`validation/page.tsx:1629-1760`) — PARTIAL.
* Browser E2E has never been executed for these pages.

## 5. Security policy and governance

Preserved and verified: Target Gate, scope, admission, approval, redaction,
audit events, sealed secrets, F1/F2/F3 untouched. Gaps: advanced-tool egress
enforcement (above); Empire probe outside egress; no global policy switches
(operator cannot disable autonomy/tools/detection at the deployment level
without editing code/DB).

## 6. Testing state

* Pure packages (`attackgraph`, `verification`, `remediation`, `detection`,
  `strategy`, `advtool`) have unit/fixture coverage.
* PG-backed server/db tests exercise admission, campaigns, retests, detection,
  graph, strategy, and the 15-step D.1 demo.
* Real external tools: **none**. `Dockerfile` pins hydra/masscan/metasploit/
  sliver/empire/starkiller/routersploit but no test runs them.
* Known host failures: F3 Windows evidence fsync (12), F1 spawned gate (1),
  Windows PowerShell/Python/path (5) — unchanged (see
  `MILESTONE_D1_TEST_REPORT.md`).

## 7. Implementation plan

Ordered, additive, reusing the existing engine. Each step ends with backend
build, relevant tests, frontend build, and an acceptance-matrix update.

**P1 — Execution correctness (known defect).**
`advtool/run.go` — execute `resolved.BinaryPath`: rewrite `inv.Argv[0]` after
`Resolve` (and re-redact); add a test proving a configured path is the one
executed. `advtool/run.go`, `advtool/advtool_test.go`.

**P2 — Central capability model + API/UI.**
New `advtool/capability.go`: derive per-operation state from registry,
health, config completeness, policy flags and run history. Extend the catalog
payload in `server/advanced_tools.go` (list/get/health) with `capabilities`.
UI: surface states per operation in `web/src/app/(main)/system/advanced-tools/page.tsx`
with i18n keys. Tests: `advtool/capability_test.go`,
`server/advanced_tools_test.go` additions.

**P3 — Central configuration (`DEVNOX_*`) with validation and visibility.**
New `config/devnox.go`: typed effective config (`DEVNOX_AUTONOMOUS_PLANNING`,
`_AUTONOMOUS_EXECUTION`, `_ADAPTIVE_CHAINING`, `_TOOL_EXECUTION`,
`_INTRUSIVE_VERIFICATION`, `_ISOLATED_PROOF`, `_REMEDIATION_RETEST`,
`_DETECTION_VALIDATION`, per-tool `DEVNOX_<TOOL>_ENABLED`, plus plan
budget/depth and per-tool timeout overrides). Defaults preserve current
behaviour; invalid values fail startup with a clear error; switches can only
restrict (never add authorization). Consume at: `advtool/run.go` (execution
off / tool disabled), `server/execution.go` (autonomy off), `advtool/plan.go`
(chaining/budget), `server/integration_api.go` (intrusive default stays
deny), retest/detection handlers (feature off). Expose sanitized
`GET /api/config/effective`; render on the advanced-tools page. Tests:
`config/devnox_test.go`, handler tests.

**P4 — Metasploit module check.**
`advtool/input.go` + `registry.go`: new `check` operation (network,
authorization required, operator-only) building
`msfconsole -q -n -x "use <module>; set RHOSTS <target>; set RPORT <port>; check; exit"`.
New parser for `The target is vulnerable|not vulnerable|check` output.
`advtool/parse.go`. Tests for builder, parser, policy refusal; stub execution
through the runner.

**P5 — RouterSploit module check.**
`advtool/input.go` + `registry.go`: `module_check` building a bounded
`rsf --module <module> --target <host> --port <port>` invocation behind the
same authorization/gate path. Parser for vulnerability/success markers.
Tests: builder validation, parser, refusal.

**P6 — Empire REST client.**
`advtool/empire.go` (new): token from env `ARTEX_EMPIRE_TOKEN` (never
persisted/returned), bounded GET to `/api/v2/listeners` and `/api/v2/agents`
through the injected client; typed results. Fix the version probe. Tests with
`httptest` fixtures, including auth-failure typing and token non-exposure.

**P7 — UI completeness.**
Detection connector form fields; retests tab switched to the D.1 task
endpoints; capability badges and effective-config panel. Frontend gates.

**P8 — Deliverables and final validation.**
The ten `DEVNOX_*` documents with executed evidence and honest statuses;
real-tool verification report marking every unavailable binary/service
`NOT TESTED — DEPENDENCY UNAVAILABLE`.

## 8. Genuine external dependencies

No Docker daemon, no hydra/masscan/msfconsole/sliver/empire/rsf binaries, no
SIEM tenant credentials on this host. Real-tool and live-connector tests are
therefore **BLOCKED BY DEPENDENCY**, not skipped for convenience. Protocol
fixtures and stubs are labelled as such everywhere.

## 9. Post-implementation status (added after P1–P8)

The baseline above is preserved unchanged. This section records what the
programme actually delivered against it. Statuses use the required vocabulary;
evidence lives in the companion `DEVNOX_*` documents named per row.

| Plan step | Outcome | Status | Where |
| --- | --- | --- | --- |
| P1 execute resolved binary path | `inv.Argv[0]` rewritten to `resolved.BinaryPath` before execution; regression test added | MET | `advtool/run.go`, tool matrix §1 |
| P2 capability registry + API/UI | `advtool/capability.go` state model with adapter/readiness/unit-test level; catalog and `/api/advanced/capabilities` expose it; UI renders per-operation states | MET | tool matrix §1, API reference §2, UI report §3 |
| P3 central configuration | `config/runtime.go` typed `DEVNOX_*` layer with precedence, bounds, issues reporting, mandatory controls and `GET /api/config/effective`; consumed by runner, campaign start and retest/detection handlers | MET (UI reads, does not edit env) | configuration reference, API reference §1 |
| P4 Metasploit module check | Module discovery/metadata/compatibility and module browser implemented; live `check`/exploit execution deliberately not exposed (policy, no fake status probe) | PARTIAL — metadata MET, execution NOT IMPLEMENTED | tool matrix §3 (Metasploit) |
| P5 RouterSploit module check | Device/service discovery and module metadata implemented; `rsf` has no read-only non-interactive check, so the limitation is surfaced in the catalog instead of fabricated | PARTIAL — discovery MET, check NOT IMPLEMENTED | tool matrix §3 (RouterSploit) |
| P6 Empire REST client | Read-only client (token, healthz, listeners, modules, telemetry), bounded, redirects refused, credentials memory-only; Starkiller syncs real Empire metadata | MET (egress PARTIAL — not proxy-routed) | tool matrix §3, security report G1/G2 |
| P7 UI completeness | Capability badges/run blocking, confirmed-vs-unverified dashboard split, execution panel modes/strategy state, detection connector fields, validation setup errors, i18n keys; all four frontend gates pass | MET (browser E2E NOT TESTED) | UI report |
| P8 deliverables and validation | Ten `DEVNOX_*` documents written with executed evidence and honest statuses; real tools marked NOT TESTED — DEPENDENCY UNAVAILABLE | MET | acceptance matrix §K |

Unchanged by this programme: F1 (`server/orchestration.go:316`), F2
(`server/mcp_policy.go:227`) and F3 (`evidence/store.go:116`) were **not
modified by P1–P8**. (The working tree still differs from the old baseline
commit at some of these paths because of earlier milestones; that work
predates this programme and is neither claimed nor reverted here.) The
evidence-store fsync failures F3 causes on Windows are reported as host-only
(12 tests), not fixed.

Remaining gaps, carried into the acceptance matrix: campaign loop does not
dispatch VERIFY/REMEDIATE/DETECT/REPORT stages automatically (engine report
§9); Metasploit/Sliver/RouterSploit execution is intentionally absent; no real
tool, service or browser ran on this host; Empire/Starkiller egress is partial.
