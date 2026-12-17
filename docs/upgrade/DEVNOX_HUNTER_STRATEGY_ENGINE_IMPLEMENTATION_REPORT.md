# DEVNOX HUNTER — Autonomous Security Reasoning & Strategy Engine

## Implementation Report

Date: 2026-11-21
Baseline commit: `e01c41e`
Predecessor: Milestone A "Autonomous Tool Selection & Adaptive Chaining"
Pre-implementation audit: `DEVNOX_HUNTER_STRATEGY_ENGINE_AUDIT.md`
Architecture: `DEVNOX_HUNTER_STRATEGY_ENGINE_ARCHITECTURE.md`
Tests: `DEVNOX_HUNTER_STRATEGY_ENGINE_TEST_REPORT.md`
API: `DEVNOX_HUNTER_STRATEGY_ENGINE_API_REFERENCE.md`

---

## 1. Summary

Milestone B adds a deterministic target-understanding, reasoning and strategy layer on top of the existing ARTEX/DEVNOX architecture. It reuses the 14-tool `advtool` registry, the Milestone A planner, the existing asset/finding/retest/tool-run tables, the existing LLM routing and the existing admission path. It adds one migration, one pure Go package, a server adapter, four agent tool actions and one dashboard page.

Nothing in the existing execution path was relaxed: the engine produces recommendations and versioned audit records, and every execution continues to pass `admitAdvancedRun` with the task target gate, scope, egress and authorization checks.

---

## 2. Files added

### 2.1 Go

| File | Lines | Purpose |
| --- | --- | --- |
| `strategy/intel.go` | 498 | Intelligence profile: properties, provenance, confidence, findings-as-facts, unknowns, digest |
| `strategy/graph.go` | 265 | Derived relationship graph with confirmed/inferred edges |
| `strategy/priority.go` | 203 | Transparent risk scoring and queue ordering |
| `strategy/reason.go` | 196 | Structured reasoning output |
| `strategy/strategy.go` | 682 | Objectives, constraints, validation, versioning, lifecycle, `Decide` |
| `strategy/enrich.go` | 202 | Optional LLM enrichment validation/application |
| `strategy/strategy_test.go` | 461 | 13 pure-engine tests |
| `server/strategy.go` | 848 | Data loading, composition, persistence, HTTP handlers, agent methods, schema seed |
| `server/strategy_test.go` | — | 7 DB-backed server tests |
| `db/strategy.go` | 186 | Append-only version/decision store |
| `db/strategy_test.go` | — | 3 DB-backed persistence tests |
| `db/migrations/0014_strategy_engine.sql` | — | Two additive tables |
| `agent/advanced_tool_strategy_test.go` | — | 3 agent-surface tests |

### 2.2 Frontend

| File | Purpose |
| --- | --- |
| `web/src/app/(main)/function/strategy/page.tsx` | Strategy Engine page (~1.4k lines) |
| `web/src/lib/types.ts` | Strategy types (intelligence, reasoning, graph, plan, strategy, payload, history, decisions) |
| `web/src/lib/api.ts` | Eight strategy client methods |
| `web/src/navigation/sidebar/sidebar-items.ts` | "Strategy Engine" entry under Intelligence |

### 2.3 Documentation

`DEVNOX_HUNTER_STRATEGY_ENGINE_AUDIT.md`, `..._ARCHITECTURE.md`, `..._IMPLEMENTATION_REPORT.md`, `..._TEST_REPORT.md`, `..._API_REFERENCE.md`.

---

## 3. Files modified

| File | Change |
| --- | --- |
| `server/server.go` | Eight task-scoped strategy routes |
| `server/orchestration.go` | Calls `seedAdvancedToolStrategyActions()` next to the existing plan seed |
| `server/advanced_tools.go` | `finishAdvancedRun` schedules `reassessStrategyAfterRun` after a run completes |
| `agent/advanced_tool.go` | `AdvancedStrategyEngine` optional interface, four actions, description, schema enum, fallback message |
| `db/migrate_test.go` | Expected migration list includes 0014 |
| `web/src/i18n/locales/tr.json` | 122 new literal keys (Turkish), placeholders matched |
| `web/src/lib/api.ts` | Strategy methods and type imports (`AdvancedToolHealth` preserved) |

No existing migration, table, column, checksum, encryption key, registry entry, API or finding/evidence row was changed or removed.

---

## 4. Behaviour delivered by requirement

### 4.1 Target Understanding Engine — implemented

- Structured profile with six property groups; every property carries value, sources, confidence, first/last seen and verification.
- Confirmed / inferred / contradicted / unknown are distinct; contradictions are preserved, not deleted.
- Findings reduced to facts where only verification and the latest completed retest confirm or contradict.
- Explicit unknown areas instead of invented values.
- A fresh task with no rows produces an empty profile plus honest gaps; it does not invent technologies, services or vulnerabilities.

### 4.2 Reasoning Engine — implemented

Machine-readable reasoning: system summary, exposed surface, risk priorities, untested areas, relevant techniques, missing evidence, next test and reason, skipped tests and reasons, change triggers, deterministic flag.

### 4.3 Strategy development — implemented

Versioned strategy with id (`<task>-v<version>`), summary, objectives (kind, area, rationale, priority, tool ops, expected evidence, success criteria, stop conditions), constraints, authorization requirements and unresolved questions. Objectives are derived from the observed profile and phase plan, not from a universal static workflow: different profiles select different phases, produce different objectives and different plans (tested).

### 4.4 Adaptive evolution — implemented (engine), wired (server)

Evidence change → new digest → new version with `supersedes` and a diff reason. Runs finishing trigger asynchronous reassessment, but only when the task already has a strategy version; the engine never creates a strategy behind the operator's back. Duplicate operations are excluded via completed/running/rejected/cancelled/retry-exhausted states. Terminal strategies are immutable unless the operator forces regeneration.

### 4.5 Relationship graph — implemented as a derived view

Eleven relation types; asset-derived edges confirmed, finding edges confirmed only with verification, test edges confirmed only on completion; inferred edges labelled. No second graph store; no unsupported path claims.

### 4.6 Risk-based prioritisation — implemented

Every score decomposes into named factors with reasons; the explanation states whether the risk is confirmed or theoretical; operator dispositions adjust the score; exposure to internet-facing assets adds weight.

### 4.7 Evidence-driven decisions — implemented

Findings without a verdict generate verification objectives. "Confirmed" only comes from verification/retest. Evidence presence and POE influence priority but do not create confirmation. Deduplication and provenance are preserved through sources, finding ids and run records.

### 4.8 Controlled execution — implemented by construction

The engine cannot execute. `Decide` returns `run`/`await_approval`/`paused`/`stop` with budget/depth left and a reason. Dispatch remains `admitAdvancedRun`. Approval records a decision and never dispatches. Pause stops autonomous selection; in-flight runs are explicitly not killed (task pause or per-run cancel remain the controls, and the API response says so).

### 4.9 Dashboard — implemented (compiled, not browser-exercised)

The page covers intelligence, graph, strategy, objectives, priorities, reasoning, plan, history, decisions, constraints and controls, with real API data only. See limitations in §7.

### 4.10 API and persistence — implemented

Eight endpoints; two additive tables; bounded reads; append-only versions; task cascade. See the API reference.

### 4.11 Tests — implemented and run

15 required scenarios mapped to tests, plus persistence, agent-surface, migration and existing gate regression tests. Results in the test report.

---

## 5. Security boundaries (verified in code and tests)

| Invariant | Evidence |
| --- | --- |
| No engine execution path | No call from `strategy/*` to any runner; `server/strategy.go` only reads, persists and returns |
| Target gate still blocks | Existing `TestAdvancedRunTargetGateBlocksUnapprovedHost` passes unchanged; engine tests never produce a tool run |
| Hydra never autonomous | `Validate` rejects `RequiresAuthorization`/non-`AgentAllowed` operations; `Decide` only surfaces hydra as `await_approval`; server test approves hydra and asserts zero hydra runs; agent refuses operator-only |
| Masscan privilege not granted | Plan reports `blocked` + `RequiresPrivilege`; strategy turns it into an authorization requirement |
| Restricted adversary tools | Registry untouched; only version/status operations exist |
| LLM cannot fabricate | Enrichment rejected wholesale on exploitation claims, hydra, unknown ops, nonexistent findings, unknown objective ids, ungrounded areas; rejection recorded |
| Credentials not exposed | Profile stores auth type or "credential" marker only; LLM payload contains recorded facts only |
| Task ownership | Every route and agent action resolves the task first; unknown task → 404 |
| No destructive DB change | 0014 is additive (`CREATE TABLE IF NOT EXISTS`); no UPDATE/DELETE of existing tables |
| Deferred issues untouched | F1/F2/F3 files were not modified |

---

## 6. Preservation

- Go module, package layout, Planner/Worker orchestration and the 14 registry entries are unchanged.
- PostgreSQL data, prior migrations and checksums are unchanged; the migration engine applies 0014 normally and still fails closed on mismatch/out-of-order (migration tests pass).
- Existing APIs are unchanged; strategy routes are additions.
- Existing dashboard pages, navigation groups and i18n contract are preserved; the new page is additive.
- No mock execution, no fake tool results, no simulated findings.

---

## 7. Limitations and unverified areas

Explicitly **not verified** in this environment:

1. **No browser E2E.** The dashboard was type-checked, linted, i18n-checked and statically exported (`/function/strategy` prerendered), but no browser session was run against a live backend.
2. **No live LLM enrichment run.** Enrichment validation is unit-tested with fabricated replies. The actual model call was not exercised against a configured provider; timeout/parse-failure fallbacks are code paths, not observed behaviour.
3. **No live external tools.** No hydra, masscan, nuclei, kiterunner or adversary tool was executed. Privilege and authorization behaviour is asserted from the registry and admission code.
4. **No Docker validation.** This host has no Docker; container builds and the packaged tool images were not exercised.
5. **No real target campaign.** All DB-backed tests use synthetic tasks/assets/findings against a local PostgreSQL instance.
6. **Host-only test failures.** The full suite still reports 26 failures on this Windows host (symlink privilege, evidence-directory fsync, PowerShell `&&`, missing Python, path separators, deferred F1 spawned-gate). They are documented in the test report and none involve the strategy engine.
7. **Stop-condition tuning.** Budget/depth/time/retry limits are enforced deterministically, but their default values (5/8/1/60) were not tuned against a real engagement.

Deferred by design:

- Approval does not dispatch; an operator must run the operation from the advanced-tools page. This is intentional, not a missing feature.
- Enrichment is optional and off-switchable; deterministic strategy is the source of truth.
- Strategy pause does not kill in-flight tool runs; task pause/per-run cancel remain the controls for that.

---

## 8. Final verdict

### Fully implemented (code present, tests pass)

- Target intelligence profile with provenance, confidence and verification classes.
- Unknown-area detection and investigation objectives.
- Deterministic reasoning output (summary, exposed, priorities, techniques, missing evidence, next, skips, triggers).
- Versioned strategy with constraints, authorization requirements and unresolved questions.
- Deterministic validation that refuses operator-only/unregistered planned operations.
- Evidence-triggered reassessment with version history and diff reasons.
- Relationship graph with confirmed/inferred provenance.
- Transparent risk scoring with theoretical-vs-confirmed labelling.
- Next-step decision with pause/cancel/time/depth/budget/retry/duplicate/approval rules.
- Append-only persistence and decision log (migration 0014 + store + tests).
- Eight task-scoped APIs.
- Four agent actions with planner/worker shared state and graceful degradation.
- Optional LLM enrichment with all-or-nothing anti-fabrication validation.
- Strategy Engine dashboard page consuming real APIs, with all literal i18n keys.
- Frontend typecheck, i18n check and static export.

### Partially implemented / wired

- **Autonomous execution loop.** The engine decides and the agent can read decisions, but automatic dispatch remains intentionally manual: no component calls `admitAdvancedRun` from a strategy decision. Execution continues through the existing operator/agent tool flow.
- **Run-completion reassessment.** Wired asynchronously and tested by direct invocation; it is not exercised through a real long-running tool execution in this environment.
- **Dashboard interactions.** Controls call real endpoints and reload, but were not clicked in a browser here.

### Unimplemented (out of scope by design)

- Automatic dispatching of operator-only tools (must never exist).
- Capability grants for privileged tools (masscan etc.).
- Exploit/payload/listener/persistence/stealth operations for restricted tools.
- A second graph store (deliberately reuses recorded rows).
- A new LLM provider or routing layer (reuses the existing one).

### Unverified (no evidence available here)

- Live LLM enrichment output quality and refusal rate.
- Browser-rendered UI and responsive behaviour.
- Docker/container packaging of the new migration.
- Behaviour against a real target, including real target-gate denials during a strategy-driven run.
- The 26 host-only failing tests (all pre-existing environment issues, unchanged by this milestone).
