# DEVNOX HUNTER — Final Acceptance Matrix

Scope: the "DEVNOX HUNTER — full autonomous framework completion" programme.
This matrix maps every requirement group to one status and names the evidence
that justifies it. Status vocabulary is the required one:

- **MET** — implemented and verified by the evidence named in the row.
- **PARTIAL** — implemented for a defined subset; the missing subset is named.
- **NOT IMPLEMENTED** — consciously absent (policy, CLI limitation, or cost);
  the reason is recorded in the named document.
- **NOT TESTED** — code exists but the verification named in the row did not
  run on this host.
- **BLOCKED BY DEPENDENCY** — cannot be run here (no binary/service/tenant).
- **FAILED** — attempted and did not pass (see `DEVNOX_TEST_REPORT.md`).

Companion documents: `DEVNOX_FULL_FRAMEWORK_AUDIT.md` (baseline and plan),
`DEVNOX_TOOL_INTEGRATION_MATRIX.md`, `DEVNOX_AUTONOMOUS_ENGINE_REPORT.md`,
`DEVNOX_CONFIGURATION_REFERENCE.md`, `DEVNOX_API_REFERENCE.md`,
`DEVNOX_UI_INTEGRATION_REPORT.md`, `DEVNOX_SECURITY_POLICY_REPORT.md`,
`DEVNOX_TEST_REPORT.md`, `DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md`.

---

## A. Architecture and preservation

| Requirement | Status | Evidence |
| --- | --- | --- |
| Extend the existing architecture; no rebuild, no second planner/engine | MET | Autonomous runs reuse `strategy` planning, the campaign state machine, `admission`/`admitAdvancedRun` and the single `advtool.Runner`. No new scheduler or execution pipeline was added (audit §7, engine report §3). |
| Existing execution engine, admission, target gate, authorization, egress, pinned dialer, redaction, audit reused | MET | `server/advanced_tools.go` admission order; `advtool/run.go` enforcement; security report §"Preserved controls". |
| F1 `server/orchestration.go:316`, F2 `server/mcp_policy.go:227`, F3 `evidence/store.go:116` untouched and not claimed fixed | MET | P1–P8 made no edit to these three files (the working tree may show earlier milestones' changes at those paths relative to the old baseline commit; this programme does not claim them and F1/F3 failures are reported as host-only, not fixed). |
| API contracts and frontend routes/components preserved | MET | All changes are additive routes/fields; existing pages extended, none removed (API reference §"Compatibility"). |
| No silent default/security-policy changes | MET | Defaults preserve prior behaviour; configuration only restricts (config reference §"Feature switches"). |

## B. Autonomous lifecycle

| Stage | Status | Evidence / gap |
| --- | --- | --- |
| DISCOVER → PLAN → EXECUTE → PARSE → EVIDENCE → REASSESS inside the campaign loop with real results | MET | Engine report §§2–4: decision → dispatch → wait → persist run → observations → reassess, with budgets, approval and recovery. |
| VERIFY stage | PARTIAL | Verification API/adapter/strategy model exist and are tested; the campaign loop does not yet dispatch verification as an automatic stage (engine report §9 gap 1). |
| REMEDIATION | PARTIAL | Lifecycle, retest scheduler and APIs implemented and tested; not campaign-dispatched (same gap). |
| DETECTION validation | PARTIAL | Connectors, correlation, coverage implemented and tested; not campaign-dispatched (same gap). |
| FINAL REPORT | PARTIAL | Report/export paths exist and are exercised by the D.1 demo steps; the campaign loop does not emit a final report itself. |
| Agent acts on real results (observations drive next decision) | MET | `admitAdvancedRun`/plan consume run history; capability `verified` requires parsed observations, never a status probe. |
| Pause / resume / cancel / budget / fail / restart recovery | MET | Campaign transitions (`strategy/executor.go`) and `recoverExecutionCampaigns`; Milestone C server tests. |

## C. Tool integrations (deep seven first)

| Tool | Status | Real-tool verification |
| --- | --- | --- |
| Hydra | MET — authorized, dashboard-only, agent refused, output redacted, no credential theft | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Masscan | MET — raw-socket privilege requirement reported honestly, normalization and graph-feed typed | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Metasploit | PARTIAL — module discovery/metadata/compatibility and module browser MET; exploit/session execution NOT IMPLEMENTED by policy; live `check` NOT IMPLEMENTED | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Sliver | PARTIAL — server/client detection, version and config-profile visibility MET; server start, implant generation, sessions and auth validation NOT IMPLEMENTED by policy | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Empire | MET (read-only REST: health, listeners, modules, telemetry) — egress PARTIAL (direct operator URL, redirects refused, not proxy-routed) | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Starkiller | MET — real Empire metadata sync via the Empire client; no fake standalone mode; static GUI serving only | NOT TESTED — DEPENDENCY UNAVAILABLE |
| RouterSploit | PARTIAL — device/service discovery and module metadata MET; module check NOT IMPLEMENTED (CLI has no read-only non-interactive check); limitation surfaced in the capability catalog | NOT TESTED — DEPENDENCY UNAVAILABLE |

The other seven registered tools (nuclei templates, osv-scanner, seclists,
kiterunner, jwt_tool, testssl, ghidra) keep their prior operation sets; no
regression was introduced (tool matrix §2).

Cross-tool obligations — install/version/config/dependency/health/capability
discovery (MET), typed adapter (MET), per-run timeout/cancel (MET), parse +
normalize (MET where a parser exists; unsupported parsers are declared),
error classification (MET: completed/failed/cancelled/rejected), evidence and
audit rows (MET), UI/API exposure (MET), unit tests (MET), real-tool tests
(NOT TESTED — DEPENDENCY UNAVAILABLE).

## D. Central capability registry

| Requirement | Status | Evidence |
| --- | --- | --- |
| Single registry exposing available/configured/ready/executing/completed/failed/unsupported/requires_configuration/requires_authorization/requires_approval/blocked_by_policy | MET | `advtool/capability.go` states and precedence; `GET /api/advanced/capabilities`. |
| UI distinguishes installed vs configured vs operational vs capable vs executed vs verified | MET | Capability panel explains each state; `executed`/`verified` derive from run history and parsed observations only (`advCapabilityRuns`). |
| Never present "fully integrated" on the strength of a status check | MET | Summary strings state adapter, unit-test level and readiness reason separately; real-tool column in every document says NOT TESTED. |

## E. Central configuration

| Requirement | Status | Evidence |
| --- | --- | --- |
| Env vars + config file + UI, documented precedence | MET | `config/runtime.go`; config reference §1–2. |
| Startup validation, invalid values surfaced, effective config visible | MET | Issues logged at startup and exposed via `GET /api/config/effective`; invalid values never take effect. |
| No secret exposure in effective config | MET | Secrets remain env-only and scrubbed; effective payload carries no secret values. |
| Env cannot widen authorization/scope/mandatory controls | MET | `MandatoryControls`/`VerificationAllows`; switches only restrict. |
| Feature switches reach runners/handlers | MET | `advtool/run.go`, `server/execution.go`, retest/detection handlers. UI panel PARTIAL (reads effective config; does not edit env). |

## F. UI integration

| Requirement | Status | Evidence |
| --- | --- | --- |
| Tools, engine, attack graph, verification, remediation, detection integrated | MET | UI report §"Pages and components"; pages consume live APIs. |
| No decorative/fake controls | MET | Every control issues a real request; unsupported actions are disabled with a reason. |
| Frontend gates | MET | `tsc`, i18n check, Biome error-level check and `next build` pass (UI report §"Gate results"). |
| Browser-level E2E on a live stack | NOT TESTED | No browser run performed on this host (UI report §"Limitations"). |

## G. Security governance

| Requirement | Status | Evidence |
| --- | --- | --- |
| Ownership/scope/authorization/egress/credential protection/audit/limits preserved | MET | Security report §"Preserved controls"; no control path edited. |
| Empire/Starkiller REST egress path | PARTIAL | Operator-configured URL, redirects refused, bounded body/time; not routed through the shared proxy (security report G1/G2). |
| No malware deployment, credential theft, stealth, destructive exploitation, exfiltration, unauthorized remote access | MET | Prohibited-capability list; Hydra is authorized testing only; no listener/session/payload creation. |
| Sealed secrets, never logged or returned | MET | Credentials memory-only or sealed at rest; `ScrubSecretEnv`; `[stored]` masking in tool views. |

## H. Database and backward compatibility

| Requirement | Status | Evidence |
| --- | --- | --- |
| Additive migrations only; no reset/drop/truncate/recreate | MET | Migrations 0013–0023 are `CREATE TABLE/INDEX IF NOT EXISTS` plus additive columns; no destructive statement introduced. |
| Preserve users/sessions/tasks/campaigns/findings/evidence/history/keys/checksums | MET | No migration rewrites or deletes those rows; existing data untouched by this programme. |
| Restart survival, transactional writes, dedupe and indexes | MET | Campaign recovery, unique active-run index, transactional DB layer; restart tests in Milestone C/D series. |

## I. Performance and reliability

| Requirement | Status | Evidence |
| --- | --- | --- |
| Bounded concurrency, per-tool timeout, cancel propagation | MET | Run gate semaphore/interval; `exec.CommandContext` with `WaitDelay`; bounded stdout/stderr buffers. |
| Retry/backoff only where safe | MET | Retries limited to idempotent scanners (`retryableTool`). |
| Worker recovery, persistent scheduling, budgets | MET | Campaign recovery, retest scheduler reclaim, `ExecutionLimits` enforcement. |
| Structured logs, redaction, evidence integrity, terminal states, race protection | MET (evidence fsync unverifiable on Windows — F3) | Redaction in runner; terminal states in state machine; `go test -race` not executed on this host (not claimed). |

## J. Layered tests

| Layer | Status | Evidence |
| --- | --- | --- |
| Unit and fixture tests (pure packages) | MET | `config`, `advtool`, `strategy`, `verification`, `detection`, `remediation`, `depscan`, `secretscan` — all PASS in this session. |
| PG-backed integration tests | MET (with host-only failures) | Full `go test ./server/`: 581 top-level — 545 PASS, 19 FAIL, 17 SKIP, 1001 s. All 19 failures traced to F1/F3/Windows tooling/async goal-seeding, none to this programme's code (test report §3). |
| Real-binary integration tests | BLOCKED BY DEPENDENCY | No binaries or Docker on this host. |
| E2E campaign tests | MET (compiled stubs/fixtures) | Milestone C campaign suite and D.1 15-step demo; no real tool dispatched. |
| Real-environment tests | BLOCKED BY DEPENDENCY | No live products/services. |
| Simulated/fixture tests never presented as real-tool tests | MET | Documents label each layer explicitly. |
| Availability reporting | MET | Every unavailable dependency is marked `NOT TESTED — DEPENDENCY UNAVAILABLE`. |

## K. Required deliverables

| # | Document | Status |
| --- | --- | --- |
| 1 | `DEVNOX_FULL_FRAMEWORK_AUDIT.md` | MET (baseline + post-implementation status section) |
| 2 | `DEVNOX_TOOL_INTEGRATION_MATRIX.md` | MET |
| 3 | `DEVNOX_AUTONOMOUS_ENGINE_REPORT.md` | MET |
| 4 | `DEVNOX_CONFIGURATION_REFERENCE.md` | MET |
| 5 | `DEVNOX_API_REFERENCE.md` | MET |
| 6 | `DEVNOX_UI_INTEGRATION_REPORT.md` | MET |
| 7 | `DEVNOX_SECURITY_POLICY_REPORT.md` | MET |
| 8 | `DEVNOX_TEST_REPORT.md` | MET |
| 9 | `DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md` | MET (real tools marked NOT TESTED) |
| 10 | `DEVNOX_FINAL_ACCEPTANCE_MATRIX.md` | MET (this document) |

---

## Verdict

**Framework completion: PARTIAL-MET.** Every requirement group is implemented
to a defined extent and verified at the code/API/UI level; the honest shortfalls
are:

1. Campaign loop does not yet dispatch VERIFY/REMEDIATE/DETECT/REPORT as
   automatic stages (they are API/agent/worker-driven).
2. Metasploit, Sliver and RouterSploit are deliberately metadata/visibility
   integrations; execution of exploits, sessions, implants or checks is
   **NOT IMPLEMENTED** by policy or CLI limitation.
3. No real binary, service or browser was available on this host; every
   real-tool and live-connector item is **NOT TESTED — DEPENDENCY UNAVAILABLE**.
4. Empire/Starkiller REST traffic is not proxy-routed (partial egress
   governance).
5. Nineteen server-test failures exist on this host; all are traced to known
   F1/F3, Windows tooling and an async goal-seeding flake, enumerated in the
   test report.

No claim of production readiness is made. Where a status above is anything
other than MET, the named document explains the exact boundary.
