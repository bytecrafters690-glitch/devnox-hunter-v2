# MILESTONE C — PRE-IMPLEMENTATION REPOSITORY AUDIT

**Project:** DEVNOX HUNTER (ARTEX codebase)
**Milestone:** C — Controlled Autonomous Execution Engine
**Date:** 2026-11-21
**Status:** Audit complete. No Milestone C implementation code written yet.
**Method:** Source-level inspection of the existing repository. No new execution was
run for this audit. Claims below cite the file and line that establish them.

---

## 1. Scope of this audit

The mandate requires that the autonomous execution engine **reuse the existing
execution path** and never create a parallel tool execution system. This audit
therefore answers five questions before any code is written:

1. What already exists that the orchestrator must call?
2. What is missing for a controlled autonomous lifecycle?
3. Which components are directly reusable, and which need small extensions?
4. Which files change, which files are new, and what does the database need?
5. What are the security risks and the exact controls that must remain in force?

The audit covers `strategy/`, `advtool/`, `server/`, `agent/`, `db/`, migrations
`0001`–`0014`, admission and dispatch, target gate, scope, egress, task lifecycle,
cancellation, strategy versioning/decisions, tool-run history, evidence and
verification, the `/function/strategy` dashboard, and the existing task/operation
APIs.

---

## 2. Executive verdict

Milestones A and B already deliver the two halves this milestone must connect:

- **A decision layer** (`advtool.BuildPlan`, `strategy.Generate/Reassess/Decide`)
  that is deterministic, persisted, and explicitly non-executing.
- **A real execution pipeline** (`admitAdvancedRun` → `CreateToolRun` →
  `StartToolRun` → `advtool.Runner.Run` → `FinishToolRun`) with target-gate,
  scope, dedup, cancellation, persistence, and agent restrictions.

The missing piece is a **persistent campaign runtime** that repeatedly asks the
existing decision layer for the next step and submits each eligible step through
the existing admission pipeline. Nothing in the existing pipeline needs to be
re-implemented; the runtime needs:

1. A persistent campaign/state machine with append-only events and checkpoints.
2. Supervised and autonomous execution modes with explicit operator start.
3. Eligibility filtering on top of (not instead of) admission.
4. Budgets, duration, retry, repetition and concurrency limits.
5. Lifecycle APIs, an agent read/control surface, and a dashboard panel.
6. Crash recovery that never blindly redispatches.

**Key finding:** the existing pipeline already contains every safety control
required by the milestone. The correct implementation is an additive orchestrator
around `admitAdvancedRun` and the existing runner, with new persistence. There is
no need — and no justification — to create a second execution path.

---

## 3. Existing execution path (the path to reuse)

### 3.1 Call graph

```
POST /api/tasks/{id}/advanced-tools/{tool}/run          server/server.go:875
  └─ runTaskAdvancedTool                                server/advanced_tools.go:482
      └─ admitAdvancedRun(ctx, task, tool, input, source, requestedBy)
                                                         server/advanced_tools.go:246
          ├─ advtool.Find / Tool.FindOperation           (registry validation)
          ├─ advState(ctx, toolID).Enabled               (operator enablement)
          ├─ op.RequiresAuthorization && !in.Authorize   (hydra-style gate)
          ├─ advGatePrecheck(ctx, task, toolID, input)   server/advanced_tools.go:224
          │    └─ gatePrecheck → intercept.GateRenderedURL
          │       server/operations.go:168 (target gate + scope)
          ├─ advPrepare → advtool.Plan(…)                (schema + argv)
          └─ pg.CreateToolRun(…)                         db/tool_runs.go:115
                └─ unique active index uq_tool_runs_active (dedup)
      └─ launchAdvanced (async)                          server/advanced_tools.go:287
          ├─ StartToolRun                                db/tool_runs.go:154
          ├─ advtool.Runner.Run(ctx, req)                advtool/run.go
          │    ├─ disabled / agent-only / authorization / privilege checks
          │    ├─ op timeout (context.WithTimeout)       advtool/run.go:147
          │    ├─ redaction + bounded output
          │    └─ in-process operations (jwt decode, inventories)
          └─ finishAdvancedRun                           server/advanced_tools.go:326
               ├─ FinishToolRun                          db/tool_runs.go:184
               └─ go reassessStrategyAfterRun(taskID)    server/strategy.go:718
```

The agent path (`RunAdvancedTool`, `server/advanced_tools.go:688`) uses the same
admission function and the same runner, but executes synchronously and refuses
operator-only operations before admission.

### 3.2 What each safety control does today

| Control | Where | Behaviour |
|---|---|---|
| Tool enabled | `advState` + `admitAdvancedRun` (`server/advanced_tools.go:257`) | Disabled tool → refusal, no run row |
| Operation exists / schema | `advPrepare` → `advtool.Plan` (`server/advanced_tools.go:161`) | Invalid input → 400, no run row |
| Operator authorization | `op.RequiresAuthorization && !Authorize` (`:260`) | Hydra and similar refused without `authorize=true` |
| Agent restriction | `RunAdvancedTool` (`:703`), `Runner.Run` (`advtool/run.go:124`), `Strategy.Validate` (`strategy/strategy.go:353`) | `AgentAllowed=false` or `RequiresAuthorization` never dispatched by an agent |
| Network needs a task | `admitAdvancedRun` (`:263`) | Network operation without a task refused |
| Target gate + scope | `advGatePrecheck` → `gatePrecheck` (`server/operations.go:168`) | Each concrete URL checked against the task's scope before a run row is created |
| Egress | `advtoolRunner` sets `Proxy: s.m.ProxyAddr()` (`server/advanced_tools.go:104`) | Network tools route through the recording MITM proxy (which paces through `egress`, `traffic/pace.go:63`) or the global proxy; no direct bypass is introduced |
| Dedup | `CreateToolRun` + partial unique index (`db/tool_runs.go:134`, `0013_advanced_tools.sql`) | An identical queued/running run returns the existing row (`created=false`) |
| Cancellation | `advJobs.cancelRun` + `CancelToolRun` (`server/advanced_tools.go:654`, `db/tool_runs.go:230`) | Running run's context is cancelled; queued run becomes `cancelled` |
| Durable history | `tool_runs` (`0013_advanced_tools.sql`) | Source, status, bounded stdout/stderr, structured summary/observations |
| Restart sweep | `FailInterruptedToolRuns` (`db/tool_runs.go:289`, called at `server/server.go:314`) | Left-over queued/running rows become `failed` with an interruption error |
| Task pause (separate) | `applyTaskControl` (`server/task_control.go:92`) | Pauses the agent engine; strategy pause is a different column (`strategy_versions.status`) |
| Auth boundary | `api := s.cors(s.requireAuth(mux))` (`server/server.go:1142`) | Every `/api/...` route except auth/health/ready requires a valid session |

### 3.3 Existing strategy persistence and decisions

- `strategy_versions` and `strategy_decisions` are append-only
  (`db/migrations/0014_strategy_engine.sql`; `db/strategy.go`).
- `strategy.Decide` (`strategy/strategy.go:541`) already computes
  `run | await_approval | paused | stop` from the persisted strategy **and the
  task's tool-run history**, enforcing pause/cancel/completed, the version time
  limit, depth, per-version budget, retry exhaustion, duplicate/running
  suppression, and operator-only approval.
- `Reassess` (`strategy/strategy.go:398`) appends a new version only when the
  intelligence digest changes; it never dispatches.
- `persistStrategy` (`server/strategy.go:251`) serialises writes with a process
  mutex and a `(task_id, version)` unique constraint.
- `reassessStrategyAfterRun` (`server/strategy.go:718`) already reassesses after
  every finished advanced run, but only updates an existing strategy and never
  creates one behind the operator's back.

**Conclusion:** the decision layer is usable as-is. The orchestrator must call it
repeatedly and must treat its `run` action as a *proposal*, then re-run admission.

---

## 4. What already exists (inventory)

| Area | Status | Evidence |
|---|---|---|
| Advanced tool registry (14 tools, flags) | Complete | `advtool/registry.go` |
| Deterministic tool selection / plan | Complete | `advtool/plan.go:310` |
| Admission, dedup, gate, enablement | Complete | `server/advanced_tools.go:246` |
| Real runner with timeout/redaction | Complete | `advtool/run.go` |
| Tool-run persistence + restart sweep | Complete | `db/tool_runs.go` |
| Strategy generation/validation/reassessment | Complete | `strategy/strategy.go` |
| Deterministic next decision | Complete | `strategy/strategy.go:541` |
| Strategy persistence + decision log | Complete | `db/strategy.go`, migration `0014` |
| Post-run automatic reassessment | Complete | `server/strategy.go:718`, `server/advanced_tools.go:343` |
| Target gate, scope, pins | Complete | `server/operations.go:168`, `intercept` |
| Egress pacing via recording proxy | Complete | `server/manager.go:839`, `traffic/pace.go:63` |
| Task pause/resume (separate concept) | Complete | `server/task_control.go:92` |
| Per-run cancellation | Complete | `server/advanced_tools.go:654` |
| Agent advanced-tool surface (list/health/run/plan/strategy*) | Complete | `agent/advanced_tool.go` |
| Strategy dashboard | Complete (Milestone B) | `web/src/app/(main)/function/strategy/page.tsx` |
| Auth on all task APIs | Complete | `server/server.go:1142` |

### 4.1 Tool policy facts that constrain the orchestrator

- **Hydra** (`advtool/registry.go:335`, attack at `:351`):
  `RequiresAuthorization=true`, `AgentAllowed=false`. It is reported by the plan as
  `operator_only` and rejected by `Strategy.Validate`.
- **Masscan** (`advtool/registry.go:301`): `RequiresPrivilege=true`,
  `AgentAllowed=true`. The plan reports it `blocked`; the runner returns
  `privilege_required` when raw sockets are unavailable (`advtool/run.go:131`).
  No code ever grants `CAP_NET_RAW`.
- **Metasploit / RouterSploit / Sliver / Empire / Starkiller**: status/version
  operations only (`advtool/registry.go:393-490`, `advtool/input.go:90-105`).
  No listener, session, payload or server start operation exists.
- **`jwt_tool/decode`** (`advtool/input.go:258`, `advtool/run.go:381`): fully
  in-process, no subprocess, no network. This is the cleanest fixture for a
  **real** end-to-end pipeline test.
- **`seclists/list`** (`advtool/input.go:211`, `advtool/run.go:371`): in-process
  inventory of a configured asset directory. Suitable for a **real autonomous**
  cycle test with a temporary asset directory.

---

## 5. Gap analysis against Milestone C

| Milestone C requirement | Current state | Gap |
|---|---|---|
| Persistent campaign state machine (§9) | None | New table + pure transition validator |
| Supervised / autonomous modes (§4) | Strategy pause exists; no campaign mode | New mode + explicit start authorization |
| Orchestration loop (§3) | `Decide` + `reassessStrategyAfterRun` exist | New runtime loop, no dispatch logic yet |
| Eligibility beyond admission (§5) | Admission covers enablement/gate/schema/scope/dedup | Input availability, privilege pre-screen, campaign budgets, task-pause check |
| Budgets/limits (§7) | Strategy budget/depth/time/retries exist | Campaign-level total/per-version/parallel/duration/consecutive-failure/repeat limits |
| Adaptive execution (§8) | Post-run reassessment exists | Loop must feed new runs into `Decide` and reassess between cycles |
| Checkpointing/recovery (§10) | Tool-run sweep exists | Campaign checkpoint table + startup recovery to `paused`; no auto-dispatch |
| Database (§11) | Latest migration `0014` | Add `0015_autonomous_execution.sql` |
| APIs (§12) | Strategy APIs exist (`server/server.go:879-886`) | Add `/execution/*` routes |
| Agent integration (§13) | Actions `strategy*` exist | Add `execution_status`, supervised `execution_start`, `execution_control`; never autonomous start |
| Dashboard (§14) | Strategy page complete | Add campaign overview/timeline/controls/limits panel |
| Audit log (§15) | `strategy_decisions` exists | Add append-only `execution_events` (no secrets) |
| Failure handling (§16) | Runner reports failures; sweep reconciles crashes | Campaign-level failure accounting and safe stop |
| Tests (§17) | 26 strategy tests pass (Milestone B) | New campaign tests, including real in-process execution |

### 5.1 Important behavioural facts discovered

1. **`Decide` does not carry an input payload.** It returns `tool_id` and
   `operation` only (`strategy/strategy.go:526`). The orchestrator must derive
   operation inputs deterministically from non-secret intelligence (target URLs,
   endpoints, hosts) or require the operator to supply them at approval time.
   Operations that need a secret (JWT token, credentials) or an operator-chosen
   path (wordlist, binary artefact) are **not eligible for autonomous dispatch**
   and are reported as such. This is the honest implementation of
   "required credentials or configuration are available".
2. **`Decide` reads `tool_runs`, not campaign events.** Policy refusals that never
   create a run row (disabled tool, missing input, privilege) would be selected
   again forever. The orchestrator must feed synthetic `rejected` run inputs into
   `Decide` (in memory) to suppress them, while storing the human-readable reason
   in `execution_events`. It must not create fake `tool_runs` rows.
3. **`tool_runs.source` has a CHECK constraint** limited to
   `dashboard|agent|system` (`0013_advanced_tools.sql`). Migration `0015` must
   extend it (drop/re-add the CHECK) to add `campaign`, preserving all rows.
4. **`FailInterruptedToolRuns` runs before `restoreTaskRuntimes`** at startup
   (`server/server.go:314`). Campaign recovery must run after it so a campaign
   never sees a stale `queued`/`running` run as still live.
5. **Task pause and strategy pause are separate.** A paused task still has an
   `active` strategy. The campaign must refuse to dispatch while the task is
   paused and record why, without mutating task state.
6. **Authentication is single-account.** There is no multi-user owner column:
   `login` accepts only `ARTEX`/`DEVNOX HUNTER`/`DEVNOX`
   (`server/auth.go:635`). "Ownership" in this deployment is the authenticated
   operator session; every endpoint is behind `requireAuth`, and every handler
   resolves the task by path id. Campaign rows store `created_by`/`authorized_by`
   as the JWT subject for audit. This limitation is documented rather than
   invented as a per-user ACL.
7. **Egress for advanced tools is proxy-based.** They route through
   `ProxyAddr()`; when capture is on, the recording proxy paces requests through
   `egress` (`traffic/pace.go:63`). The orchestrator changes none of this.
8. **In-process operations exist**, which makes genuine pipeline tests possible
   without Docker or installed binaries: `jwt_tool/decode` and `seclists/list`.

---

## 6. Reusable components (no rewriting)

| Component | Reuse |
|---|---|
| `admitAdvancedRun` | The only admission entry for every campaign dispatch |
| `advtool.Runner` via `advtoolRunner` | The only execution engine |
| `StartToolRun`/`FinishToolRun`/`CancelToolRun` | Lifecycle persistence |
| `advGatePrecheck`/`gatePrecheck` | Target gate + scope |
| `advState` | Tool enablement/configuration |
| `strategy.Decide` | Next-step proposal |
| `strategy.Validate` | Rejects operator-only/unknown operations |
| `strategy.Reassess` + `persistStrategy` | Versioned evidence-driven strategy updates |
| `buildStrategySnapshot`/`strategyInput` | Intelligence + run history assembly |
| `db.ToolRun` dedup | Duplicate/concurrent dispatch suppression |
| `FailInterruptedToolRuns` | Crash reconciliation of runs |
| `isTerminalStatus` | Task-state eligibility |
| `requireAuth`/`approver` | Authentication and actor identity |
| `execution_events` | New append-only audit log (pattern mirrors `strategy_decisions`) |

**Explicit non-goal:** no second planner, no second runner, no shell execution
path, no model-driven dispatch. The LLM may read campaign state and reason, but
only the deterministic runtime submits operations, and only through
`admitAdvancedRun`.

---

## 7. Files to modify

| File | Change | Risk |
|---|---|---|
| `db/migrations/0015_autonomous_execution.sql` | **New** additive migration: 3 tables, indexes, extend `tool_runs.source` CHECK to include `campaign` | Low; additive, no data rewrite |
| `db/execution.go` | **New** campaign store: create/get/list, CAS transitions, events, checkpoints, recovery, counts | Low |
| `strategy/executor.go` | **New** pure state machine, limits, eligibility, input derivation, stop classification | Low (pure) |
| `server/execution.go` | **New** campaign runtime: start/pause/resume/cancel/approve/limits, loop, dispatch via admission, events, recovery | Medium; must not bypass admission |
| `server/server.go` | Register 9 routes; add execution manager fields; call recovery after `FailInterruptedToolRuns`; seed agent actions | Low |
| `server/advanced_tools.go` | Extract the synchronous admit→start→run→finish sequence into a shared helper used by `RunAdvancedTool` and the campaign runtime (behaviour unchanged) | Low |
| `agent/advanced_tool.go` | Add `execution_status`, `execution_start` (supervised only), `execution_control`; new optional interface | Low |
| `web/src/app/(main)/function/strategy/page.tsx` | Add Autonomous Execution panel | Low |
| `web/src/lib/api.ts` | Add execution client methods | Low |
| `web/src/lib/types.ts` | Add execution types | Low |
| `web/src/i18n/locales/tr.json` | Add Turkish keys for the panel | Low |

Files **not** touched: `strategy/strategy.go`, `advtool/*` (registry/runner/plan),
`server/task_control.go`, existing migrations, existing strategy routes and
tests. The only change inside `server/advanced_tools.go` is a mechanical
extraction with identical behaviour.

---

## 8. New files

```
docs/upgrade/MILESTONE_C_PRE_IMPLEMENTATION_AUDIT.md   (this file)
docs/upgrade/MILESTONE_C_IMPLEMENTATION_REPORT.md
docs/upgrade/MILESTONE_C_TEST_REPORT.md
docs/upgrade/MILESTONE_C_API_REFERENCE.md
docs/upgrade/MILESTONE_C_EXECUTION_ARCHITECTURE.md
docs/upgrade/MILESTONE_C_DEPLOYMENT_MIGRATION_GUIDE.md
db/migrations/0015_autonomous_execution.sql
db/execution.go
db/execution_test.go
strategy/executor.go
strategy/executor_test.go
server/execution.go
server/execution_api_test.go
server/execution_runner_test.go
```

No existing file is deleted or replaced.

---

## 9. Proposed database design (migration 0015)

The migration is append-only and additive. It does not touch `strategy_versions`,
`strategy_decisions`, `tool_runs` rows, tasks, users, assets, findings or evidence.

### 9.1 `execution_campaigns`

| Column | Type | Purpose |
|---|---|---|
| `id` | BIGSERIAL PK | Campaign id |
| `task_id` | BIGINT FK tasks ON DELETE CASCADE | Scope |
| `state` | TEXT CHECK (10 states) | `created/ready/running/waiting_approval/paused/stopping/completed/cancelled/failed/budget_exhausted` |
| `mode` | TEXT CHECK (`supervised`,`autonomous`) | Execution mode |
| `strategy_version` | INTEGER | Version the loop is operating on |
| `authorized_by`, `authorized_at` | TEXT, TIMESTAMPTZ | Explicit start authorization |
| `limits` | JSONB | Validated limit object |
| `usage` | JSONB | Counters: operations, per_version, consecutive_failures, attempts map, started_at |
| `pending_decision` | JSONB | Supervised approval checkpoint (no secrets) |
| `current_run_id` | BIGINT FK tool_runs ON DELETE SET NULL | In-flight execution |
| `last_decision` | JSONB | Last deterministic decision |
| `stop_reason`, `stop_limit` | TEXT | Human reason + which limit stopped it |
| `last_error` | TEXT | Diagnostic |
| `created_by`, `created_at`, `started_at`, `ended_at`, `updated_at` | audit | Audit |

Constraints/indexes:

- `UNIQUE (task_id) WHERE state IN ('created','ready','running','waiting_approval','paused','stopping')`
  → at most one active campaign per task; makes duplicate start requests fail
  atomically.
- index on `(task_id, id DESC)`.

### 9.2 `execution_events` (append-only)

`id`, `campaign_id` FK cascade, `task_id` FK cascade, `kind`, `strategy_version`,
`tool_id`, `operation`, `run_id` FK set-null, `outcome`, `reason`, `detail` JSONB,
`created_at`. Indexed by `(campaign_id, id DESC)` and `(task_id, id DESC)`.

Fixed event kinds: `campaign_started`, `mode_selected`, `decision`,
`operation_selected`, `admission_accepted`, `admission_rejected`,
`operation_dispatched`, `operation_completed`, `operation_failed`,
`retry_scheduled`, `evidence_updated`, `strategy_reassessed`, `approval_requested`,
`approved`, `rejected`, `paused`, `resumed`, `cancelled`, `limit_reached`,
`budget_exhausted`, `campaign_completed`, `campaign_failed`, `recovered`.

`reason`/`detail` are produced by the runtime and must never contain credentials,
tokens or request bodies. Tool output is already redacted and size-capped by the
runner and stays in `tool_runs`; events carry only a short summary reference.

### 9.3 `execution_checkpoints` (append-only)

`id`, `campaign_id` FK cascade, `task_id` FK cascade, `state`,
`strategy_version`, `usage` JSONB, `last_decision` JSONB, `last_event_id`,
`note`, `created_at`. Written after every completed cycle and every state change.
Recovery reads the newest checkpoint for diagnostics; the campaign row remains
the authoritative state.

### 9.4 `tool_runs.source`

```sql
ALTER TABLE tool_runs DROP CONSTRAINT IF EXISTS tool_runs_source_check;
ALTER TABLE tool_runs ADD CONSTRAINT tool_runs_source_check
  CHECK (source IN ('dashboard','agent','system','campaign'));
```

All existing rows remain valid; no data is rewritten.

### 9.5 Migration safety

- Embedded loader (`db/migrate.go:61-93`) enforces `NNNN_slug.sql`, sorted order,
  and SHA-256 checksums of applied files (`:151`). `0015` is appended; checksums
  of `0001`–`0014` do not change.
- The migration runs in one transaction with its `schema_migrations` row
  (`db/migrate.go:179`).
- No `DROP TABLE`, `TRUNCATE`, `ALTER COLUMN TYPE`, or data backfill.

---

## 10. Security risk register

| Risk | Control already present | Required orchestrator behaviour |
|---|---|---|
| Autonomous dispatch of hydra | `RequiresAuthorization`, `AgentAllowed=false`, `Strategy.Validate` | Campaign eligibility rejects `RequiresAuthorization \|\| !AgentAllowed` in **both** modes. Hydra stays operator-run from the existing dashboard flow. An operator "approval" of a strategy decision never dispatches hydra. |
| Privilege escalation for masscan | Runner `privilege_required`; no capability grant code | Eligibility pre-screens `RequiresPrivilege`; never attempts to elevate; records the limitation. |
| Out-of-scope target | `advGatePrecheck` + `gatePrecheck` | Every dispatch still calls `admitAdvancedRun`; no direct runner call. |
| Gate bypass for templated URLs | Rendered-URL gate at run time | Unchanged; admission is mandatory. |
| Egress bypass | Proxy routing + `egress` pacing | Unchanged; the campaign does not spawn processes itself. |
| Disabled tool | `advState` check in admission | Rejection recorded; no alternative path. |
| Duplicate/concurrent dispatch | `CreateToolRun` + unique index; `StartToolRun` CAS | Campaign serialises per task via the unique active-campaign index and per-campaign goroutine lock. |
| Restart redispatch | `FailInterruptedToolRuns` sweep | Recovery marks interrupted campaigns `paused`; never auto-dispatches; requires operator resume. |
| Secret leakage in events | Runner redaction for runs | Events store only tool/op/reason/outcome/short summary; approval inputs are held in memory and never persisted. |
| LLM bypass | LLM is not in the dispatch path | Campaign reassessment uses deterministic `persistStrategy` with `enrich=false`; the agent cannot start an autonomous campaign. |
| Operator-only approval confusion | `approveTaskStrategyAction` records only | Campaign approval is a separate endpoint bound to `(campaign, strategy_version, tool, operation)`; it still runs admission, which re-checks authorization. |
| Task/strategy pause confusion | Separate columns | Paused task blocks dispatch; paused strategy produces `paused` decision; campaign records which one. |
| Cancellation race | `advJobs` cancel + `CancelToolRun` | Cancel sets `stopping`, cancels the campaign context and the in-flight run, then CAS to `cancelled`; a late finish cannot resurrect the run (`FinishToolRun` only updates queued/running). |

**Hard invariant:** the campaign runtime contains no code that builds an `argv`,
starts a process, or calls `Runner.Run` directly. It obtains a `ToolRun` only
from `admitAdvancedRun` and passes that run to the shared synchronous helper.

---

## 11. Execution mode design

### Supervised

1. Loop obtains a `run` decision.
2. Persists the decision in `pending_decision`, state `waiting_approval`, emits
   `approval_requested`.
3. Operator calls `POST /execution/approve` with `approve:true` and, if needed,
   the operation's input (for example a JWT token supplied by the operator).
4. The endpoint validates the pending decision, stores no secrets, CAS
   `waiting_approval → ready`, and launches the loop with an in-memory approval
   token.
5. The loop dispatches that exact operation once through admission.
6. Rejection (`approve:false`) records a synthetic rejected input and resumes the
   loop to the next candidate.

### Autonomous

1. Operator starts with `{mode:"autonomous", authorize:true}`.
2. The loop dispatches eligible `run` decisions without per-operation approval.
3. Operator-only and privileged operations are never eligible.
4. Pause/cancel remain available; every admission control still applies.

**Start rules:** explicit `authorize:true`; an existing strategy; strategy not
paused/cancelled/completed; task non-terminal and not paused; no other active
campaign for the task. Nothing starts on boot.

---

## 12. Limits (defaults and ranges)

| Limit | Default | Range | Enforcement |
|---|---|---|---|
| `max_operations` | 10 | 1–50 | Total admitted operations in the campaign |
| `max_operations_per_version` | 5 | 1–50 | Admitted operations while on one strategy version |
| `max_parallel` | 1 | 1–4 | Concurrent dispatches (default serial) |
| `max_depth` | strategy value (8) | 1–100 | Delegated to `Decide` depth |
| `max_duration_minutes` | 60 | 1–1440 | Campaign wall clock from `started_at` |
| `operation_timeout_seconds` | 0 (tool's own) | 0–3600 | Extra per-dispatch context timeout |
| `max_retries` | strategy value (1) | 0–5 | `min(strategy, limit)` |
| `max_consecutive_failures` | 2 | 1–10 | Stops with `failed` |
| `max_repeated_operations` | 0 | 0–5 | Attempts per tool/op beyond the first |
| `max_budget` | 10 | 1–50 | Same counter as `max_operations` (total) |

The stop that ends a campaign is written to `stop_limit` and `stop_reason` and
emitted as `limit_reached` + the terminal event.

---

## 13. Runtime loop (concrete)

```
runCampaign(campaignID):
  defer release goroutine slot
  for:
    c := load campaign
    if c.state in {paused, waiting_approval, stopping, terminal}: return
    if ctx cancelled: CAS stopping→cancelled; return
    if duration exceeded: stopWith("budget_exhausted","duration")
    if task paused: CAS → paused (reason "task paused"); return
    strategy := latest persisted strategy   // must exist
    runs := tool_runs(task) + synthetic policy rejections/cancelled attempts
    decision := strategy.Decide(strategy, runs, now)
    event(decision)
    switch decision.Action:
      paused  -> CAS → paused; return
      stop    -> classifyStop -> CAS terminal; return
      await_approval -> if autonomous: terminal ("operator-only remains operator-controlled")
                        else CAS → waiting_approval, persist pending, return
      run:
        if !campaignEligible(decision): record rejection; continue (synthetic reject)
        input, why := deriveInput(strategy intel, tool, op)
        if why != "": record rejection; continue
        if supervised && no approval for this decision: CAS → waiting_approval; return
        run, created, err := admitAdvancedRun(...)
        if err: record admission_rejected; continue
        if !created && run.Status in {queued,running}: wait/reconcile; continue
        check campaign operation budgets BEFORE admission when possible (pre-check)
        CAS → running; persist current_run_id; event dispatched
        res := executeAdmittedRun(ctx, task, run, input, "campaign", authorized=false)
        event completed/failed; update usage; persist checkpoint
        reassess: snapshot + persistStrategy(force=false, enrich=false)
        event strategy_reassessed (only when a new version was written)
        loop
```

`executeAdmittedRun` is the extracted body of `RunAdvancedTool` (start, run,
finish, return result); no new execution semantics are added.

---

## 14. Crash recovery

At startup, after `FailInterruptedToolRuns`:

1. `created` campaigns → `failed` ("abandoned before start").
2. `running` / `stopping` campaigns → `paused` with `stop_reason`
   "server restarted during campaign; active run was reconciled by the startup
   sweep; operator must resume".
3. Record a `recovered` event with the reconciled run id and its final status.
4. `ready` / `waiting_approval` / `paused` stay as-is; no goroutine is launched.
5. Never dispatch during recovery.

A resumed campaign continues from persisted state; the latest checkpoint provides
diagnostics. If the reconciled run is `completed`, the next `Decide` sees it and
moves on. If it is `failed`, retry policy applies (bounded).

---

## 15. API surface (to add)

All routes are registered on the existing authenticated mux (after
`server/server.go:886`) and resolve the task by `{id}`.

| Method + path | Purpose |
|---|---|
| `POST /api/tasks/{id}/execution/start` | Explicit start `{mode, authorize, limits, reason}` |
| `GET /api/tasks/{id}/execution` | Current campaign, decision, limits, usage, counts |
| `GET /api/tasks/{id}/execution/history` | Campaign list (newest first) |
| `GET /api/tasks/{id}/execution/events?campaign=&limit=` | Append-only event timeline |
| `POST /api/tasks/{id}/execution/pause` | CAS to `paused` (no new dispatch) |
| `POST /api/tasks/{id}/execution/resume` | CAS `paused → ready`, relaunch loop |
| `POST /api/tasks/{id}/execution/cancel` | CAS to `stopping`, cancel in-flight run, terminal `cancelled` |
| `POST /api/tasks/{id}/execution/approve` | `{campaign, tool, operation, approve, input?, reason}` |
| `GET /api/tasks/{id}/execution/limits` | Effective limits + defaults |
| `PUT /api/tasks/{id}/execution/limits` | Validate and persist; applied next cycle |

Status codes follow existing conventions (`writeErr`): 400 invalid input,
401 unauthenticated, 404 unknown task/campaign, 409 conflicting state,
422 failed validation.

---

## 16. Agent surface (to add)

A new optional interface (like `AdvancedStrategyEngine`) implemented by the
server:

```
AdvancedExecutionStatus(ctx, taskID) (any, error)
AdvancedExecutionStartSupervised(ctx, taskID, limits) (any, error)
AdvancedExecutionControl(ctx, taskID, action, reason) (any, error)
```

Agent actions: `execution_status`, `execution_start` (supervised only),
`execution_control` (pause/resume/cancel). An agent can never start an
autonomous campaign; autonomous start is an operator API action. The agent never
supplies a shell command and every dispatch still goes through admission.

---

## 17. Dashboard integration plan

Extend `/function/strategy` (`web/src/app/(main)/function/strategy/page.tsx`)
with an "Autonomous Execution" section:

- **Overview:** state, mode, strategy version, elapsed, completed/running/waiting
  counts, remaining budget/depth, stop reason.
- **Timeline:** `execution_events` rendered in order (selection reason, admission
  result, execution status, result summary, reassessment, next decision).
- **Controls:** start (mode + authorize checkbox), pause, resume, cancel,
  approve/reject pending decision (with optional input), limits editor.
- **Transparency:** unavailable tools from `authorization_requirements` and plan
  skipped entries; why the campaign stopped (`stop_limit` + `stop_reason`).
- **Data:** only real API responses; poll every 3 s while the campaign is active.
- **Conventions:** existing `api` client, types, Card/Button/Badge/Input
  components, Turkish i18n keys with matching placeholders.

---

## 18. Test strategy (and honesty boundary)

| Layer | What runs | Real or mocked |
|---|---|---|
| `strategy/executor_test.go` | State transitions, limits, classification, input derivation | Pure, no I/O |
| `db/execution_test.go` | Migration 0015, CRUD, CAS, unique active campaign, cascade, recovery | Real PostgreSQL (skipped without DSN) |
| `server/execution_api_test.go` | Auth, validation, start/duplicate, pause/resume/cancel, approve, limits, ownership boundary | Real HTTP stack + real DB |
| `server/execution_runner_test.go` | **Autonomous real cycle** using `seclists/list` (in-process, temp asset dir); **supervised real cycle** using `jwt_tool/decode` (in-process, no network) | Real admission + real runner, no external binaries or network |
| Gate/scope tests | Crafted strategy selecting `testssl/scan` against an out-of-scope host; admission rejects before execution | Real gate, no network traffic |
| Policy tests | Hydra never eligible; masscan privilege pre-screen; disabled tool rejection | Real registry admission |
| Concurrency tests | Two simultaneous starts; duplicate dispatch; synthetic `rejected` suppression | Real DB indexes/CAS |
| Recovery tests | Simulate interrupted campaign + `FailInterruptedToolRuns`; verify `paused` and no dispatch | Real DB |
| Failure tests | Injected run failure/timeout; consecutive-failure limit; stop reason | Injected result or in-process fixture |
| LLM failure | Campaign reassessment is deterministic and does not call the LLM | Real |
| Finding safety | Completed run creates no finding automatically | Real |

Tests that inject a fake execution result are labelled **mocked** in the test
report. The two in-process operations above provide genuine end-to-end coverage
of admission + execution + persistence + reassessment without Docker, binaries or
live targets. No test in this milestone performs a real pentest or live external
tool execution; the test report will state that explicitly.

---

## 19. Implementation sequence

1. **Audit** (this document). ✅
2. Migration `0015` + `db/execution.go` + DB tests.
3. `strategy/executor.go` pure state machine/limits/inputs + unit tests.
4. Shared synchronous execution helper extraction in `server/advanced_tools.go`
   (no behaviour change) and `server/execution.go` runtime.
5. Routes + startup recovery + agent actions.
6. API/integration tests (26 scenarios).
7. Dashboard panel + client + types + i18n.
8. Full validation (`go build`, `go vet`, tests, `tsc`, Biome, i18n, static
   build) and the five remaining reports.

Each step is independently compilable and testable; existing routes, migrations,
data and tests remain untouched.

---

## 20. Preservation and deferred issues

- No existing table is dropped or rebuilt; no row is deleted.
- Migrations `0001`–`0014` and their checksums stay byte-identical.
- No encryption key, JWT key or stored credential is rotated.
- Existing API routes, strategy routes, advanced-tool routes and dashboard
  behaviour stay backward compatible.
- **Deferred issues F1, F2, F3 remain untouched:**
  - F1: spawned child task Target Gate regression.
  - F2: MCP dial-time private-address / DNS-rebinding SSRF.
  - F3: Windows evidence directory fsync.
- No mock implementation replaces a real one; the orchestrator calls the real
  admission and runner.

---

## 21. Acceptance mapping

| Acceptance criterion | Planned verification |
|---|---|
| Operator explicitly starts an authorized campaign | API test: missing `authorize` → 400; valid → `ready` |
| Engine reads the real strategy | Start refuses when no strategy exists; loop loads latest version |
| Selects eligible operations automatically | Autonomous fixture (`seclists/list`) completes a real cycle |
| Executes through existing admission | Assert `tool_runs.source='campaign'` and admission events |
| Results captured from actual execution | Real in-process result stored in `tool_runs` |
| Evidence updates intelligence | Reassessment event + version/history check |
| Reassessment changes subsequent decisions when justified | Unit test of loop with synthetic evidence change |
| Multiple controlled cycles | Fixture with two selected operations |
| Pause/resume/cancel | API + state-machine tests |
| Budgets and stop conditions | Limit tests with recorded `stop_limit` |
| Survives restart safely | Recovery test: `paused`, no dispatch |
| Duplicate execution prevented | Concurrent start + dedup tests |
| Hydra/restricted operations remain restricted | Eligibility + admission tests |
| Gate/scope/egress not bypassed | Out-of-scope dispatch rejected |
| Dashboard shows real state/reasoning | Static build + page wiring review; browser E2E only if actually run |
| DB changes additive/backward compatible | Migration test applying `0015` over `0001–0014`; checksum check |
| Existing tests intact | Full `go test ./strategy ./db ./server ./agent` comparison |
| Documentation delivered | Six reports in `docs/upgrade/` |

---

## 22. Open decisions resolved by this audit (no user input required)

1. **Campaign runtime language:** Go, in the server process, because the existing
   pipeline is Go and runs in-process.
2. **No separate execution service:** a second service would duplicate admission
   and gate logic, violating the milestone.
3. **Default mode:** no default; the start request must state `mode` and
   `authorize:true`.
4. **Approval inputs:** supplied per approval and kept in memory; never persisted.
   This is required to avoid storing tokens in the execution log.
5. **Agent autonomy:** agents may start only supervised campaigns. Autonomous
   start is operator-only. This follows §13 ("do not create an unrestricted tool
   execution capability") and §6.
6. **Parallelism:** default 1. Higher values are allowed but bounded; the loop
   never dispatches the same operation twice concurrently because admission and
   the `tool_runs` unique index enforce it.
7. **Recovery policy:** interrupted campaigns pause and require operator resume;
   no automatic redispatch.

---

*End of pre-implementation audit. Implementation may now begin, in the order of
section 19.*
