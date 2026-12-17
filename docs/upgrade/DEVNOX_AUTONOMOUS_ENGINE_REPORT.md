# DEVNOX HUNTER — Autonomous Engine Report

Date: 2026-11-22. Covers the DISCOVER → … → FINAL REPORT lifecycle as built on
the existing strategy engine, orchestrator and tool registry. No second
planner or execution pipeline was introduced.

Repository map:

- `strategy/` — intelligence input, deterministic plan generation, decision
  making, reassessment, campaign state machine, limits, eligibility.
- `server/strategy.go` — strategy persistence/versioning, API, control.
- `server/execution.go` — campaign runtime: start guardrails, loop, dispatch,
  approval, pause/resume/cancel, budgets, recovery.
- `server/advanced_tools.go` — the single advanced-run admission + lifecycle.
- `server/retest_worker.go` — durable retest scheduler.
- `verification/`, `remediation/`, `detection/`, `attackgraph/`, `report/` —
  the lifecycle stages those APIs drive.

---

## 1. Stage-by-stage status

| Stage | Implementation | Status |
| --- | --- | --- |
| DISCOVER | Agent tools `insert_assets` / `ingest_bbot` / `ingest_scan_output`; planner intents; advanced-tool runs | PARTIAL — agent/API-driven; the campaign loop executes tools but does not run an independent discovery stage |
| COLLECT INTEL | `server/strategy.go` builds intelligence from findings/assets/tool runs; snapshots via `/intelligence/refresh` | PARTIAL — snapshot materialization is API-triggered |
| TARGET PROFILE | Deterministic `advanced_plan.go` + `advtool/plan.go` | MET (unit tests) |
| ATTACK SURFACE | Task scope + target gate for every network operation | MET (enforcement); discovery remains agent/API-driven |
| ATTACK GRAPH | Typed graph (`attackgraph/`), path derivation, stable signatures, evidence-gated states | MET (unit + API + E2E) |
| OBJECTIVES / STRATEGY | `strategy.Generate`, versioning, validation, decision log | MET (unit + server tests) |
| TOOL SELECTION / PLAN | `strategy.Decide` + eligibility verdicts + deterministic chain plan | MET (unit tests) |
| EXECUTE | Campaign loop → `performAdvancedRun` (same admission used by dashboard/agent) | MET (campaign tests + E2E) |
| PARSE / NORMALIZE | Typed parsers; observations only, capped | MET (unit) |
| EVIDENCE | `tool_runs` observations; finding evidence path unchanged | MET |
| REASSESS | `strategy.Reassess` invoked after runs and after evidence changes; version bump with reason | MET (strategy only; does not itself refresh intel/paths) |
| VERIFY | `verification/`; recommendation surfaced in strategy (`rec-path-*`, kind `verification`) | PARTIAL — executable via API and consumed by strategy, but not dispatched by the campaign loop |
| REMEDIATION | `remediation/` lifecycle with approvals | PARTIAL — API-driven; not campaign-dispatched |
| RETEST | Durable worker with restart survival, dedupe, sealed credentials, revalidation | MET (worker + E2E restart proof) |
| DETECTION | Connectors, bounded queries, correlation, MITRE coverage | MET (fixture + E2E); not campaign-dispatched |
| FINAL REPORT | JSON/GraphML/DOT export with secret scan | MET (on-demand); not a campaign terminal event |

Conclusion: every lifecycle stage is implemented and interconnected by real
data, and the campaign loop covers plan → execute → parse → evidence →
reassess with budgets and approvals. The campaign loop does **not** itself
dispatch verification, remediation, retest scheduling, detection evaluation or
report generation; those stages are driven by the operator/agent APIs and the
durable retest worker, with the strategy consuming their evidence. That
automation gap is the main PARTIAL in this report and is stated again in the
acceptance matrix.

## 2. Decision model

`strategy.Decide` is deterministic for the same inputs:

- candidate selections come from the generated strategy plan;
- each candidate is filtered by an eligibility verdict
  (`strategy.CheckEligibility`) covering configuration, privileges, target
  gate, authorization state, depth and per-operation counts;
- the decision records action, target selection, reason and stop reason;
- refusing candidates produces a typed rejection rather than silent skipping.

Budgets are enforced at decision and execution time: maximum operations,
operations per strategy version, maximum depth, wall-clock duration, retries
and consecutive failures (`strategy.ExecutionLimits`). Exhaustion is a
terminal campaign state (`budget_exhausted`) with a recorded reason.

## 3. Campaign state machine

States (`strategy/executor.go:22`): `created`, `ready`, `running`,
`waiting_approval`, `paused`, `stopping`, `completed`, `cancelled`, `failed`,
`budget_exhausted`.

Events: `start`, `approve`, `reject_approval`, `pause`, `resume`, `cancel`,
`stop_request`, `stopped`, `budget`, `fail`, `complete`, `recover_created`,
`recover_active`.

`NextExecState` rejects any move the transition table does not allow, so an
illegal transition cannot be persisted. Terminal states admit no further work.

Modes: `supervised` (each dispatch may require an operator approval) and
`autonomous` (dispatch proceeds within limits). Both modes use the same
admission path, target gate and run lifecycle.

## 4. Start guardrails

`startExecutionCampaign` refuses, in order, when:

1. the database is unavailable;
2. `DEVNOX_AUTONOMOUS_EXECUTION=false`;
3. the mode is not `supervised`/`autonomous`;
4. `authorize` is not true;
5. limits are invalid;
6. the task is terminal or paused;
7. no active strategy exists.

The dashboard reproduces guardrail 2 before showing Start, and shows the
server-accepted modes from the status payload instead of hardcoding them.

## 5. Execution path

1. The loop asks `strategy.Decide` for the next action.
2. Eligibility and the task target gate are re-checked at dispatch time (the
   gate is never trusted from an earlier stage).
3. The run is admitted through `admitAdvancedRun` — the same function the
   dashboard and agent use — which enforces tool enablement, authorization,
   network scope, input validation and dedupe.
4. `performAdvancedRun` applies the run gate (concurrency/rate), runtime
   timeout, retries for idempotent scanners only, and persists the terminal
   result.
5. The loop records the decision/event, updates counters, and calls
   `strategy.Reassess`; a changed evidence set bumps the strategy version with
   a reason.
6. In supervised mode a candidate may pause the campaign in
   `waiting_approval`; approval or rejection is persisted and the loop resumes.

Pause/resume/cancel are persisted state transitions. Cancel requests a drain
(`stop_request` → `stopping`), cancels the in-flight run context, and only then
finalises as `cancelled`. Pause does not kill an in-flight run; the next
decision waits for resume.

## 6. Reliability and recovery

- **Persistent scheduling:** campaign state, limits, events and decision log
  live in PostgreSQL (migrations `0015_autonomous_execution.sql` and the D/D.1
  additions). A server restart re-reads them.
- **Recovery:** `recoverExecutionCampaigns` maps `created` → `failed` (never
  started) and `running`/`stopping` → `paused`, so a restart never resumes
  work silently; an operator or the status API can resume deliberately.
- **Retests:** `server/retest_worker.go` claims due jobs from the database,
  revalidates task scope, finding, remediation state and credentials, and
  survives restart (proved by the E2E demo constructing a second worker).
- **Dedupe:** active advanced runs are deduplicated per
  (task, tool, operation, input hash); duplicate retest schedules return the
  existing job.
- **Terminal states:** every campaign and run ends in a recorded terminal
  state with a reason; nothing is left "running" by an ordinary failure.
- **Concurrency:** runs are bounded by `DEVNOX_TOOL_CONCURRENCY` and
  `DEVNOX_TOOL_RATE_LIMIT_MS`; per-campaign `max_parallel` bounds the loop.

## 7. Human-in-the-loop boundaries

- Authorization-gated operations (Hydra) require an explicit per-run tick and
  can never be dispatched by the agent.
- Supervised mode can require approval per decision.
- Verification strength is bounded by runtime configuration.
- The campaign never bypasses the target gate; a plan can only contact hosts
  the task scope approves.
- No payload, listener, session or exploit operation exists to dispatch.

## 8. Tests (executed evidence)

- `strategy` package: plan generation, validation, decisions, eligibility,
  limits, transitions, reassessment (`go test ./strategy/` — PASS).
- `server` campaign tests: start guardrails, dispatch, supervised approval,
  pause/resume/cancel, budget exhaustion, recovery, dedupe (Milestone C suite,
  26 scenarios — PASS as recorded in the Milestone C test report; the current
  full server run is reported separately).
- Milestone D.1 E2E demo (`TestMilestoneD1EndToEndDemo`): 15 steps from raw
  facts through strategy versions, path derivation, verification, remediation,
  retest scheduling/execution/restart, detection and report export — PASS on a
  previous run of this working tree; it passes again in the final full server
  run.
- Final full server run (2026-11-22): 581 top-level tests — 545 PASS, 19 FAIL
  (all host-only), 17 SKIP, 1001 s. All 26 execution/campaign tests passed. See
  `DEVNOX_TEST_REPORT.md` §3–4.
- No real external tool was dispatched by any campaign test on this host
  (binaries unavailable); campaign tests use compiled stubs and fixtures and
  are labelled as such.

## 9. Gaps and next steps

1. Campaign-dispatch verification/remediation/detection/report as optional
   pipeline stages (the strategy already models them), keeping the same
   admission and approval path.
2. Materialize intel snapshots and attack paths inside the loop when evidence
   changes, instead of relying on the operator to trigger refresh.
3. Add a browser-level E2E run against a live stack (not executed here).
4. Real-tool campaign verification on a host with Docker and the pinned
   binaries (dependency unavailable here).
