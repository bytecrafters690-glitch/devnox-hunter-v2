# DEVNOX HUNTER — Controlled Autonomous Execution Engine

## Execution Architecture (Milestone C)

Date: 2026-11-22
Baseline commit: `e01c41e`
Pre-implementation audit: `MILESTONE_C_PRE_IMPLEMENTATION_AUDIT.md`
Implementation report: `MILESTONE_C_IMPLEMENTATION_REPORT.md`
Test report: `MILESTONE_C_TEST_REPORT.md`
API reference: `MILESTONE_C_API_REFERENCE.md`
Deployment guide: `MILESTONE_C_DEPLOYMENT_MIGRATION_GUIDE.md`

---

## 1. Design position

The execution engine is an **orchestrator, not an executor**. It decides *what* should run next from the persisted strategy, resolves whether that operation is currently admissible, and then hands it to the one admission path the dashboard and the agent already use — `admitAdvancedRun` (`server/advanced_tools.go`). It never builds a command line, never spawns a binary directly, and never provides a second execution route.

```
 strategy/strategy.go        strategy/executor.go            server/execution.go
 ┌──────────────────┐        ┌──────────────────────┐        ┌────────────────────────────────────┐
 │ profile, plan,   │        │ pure policy:         │        │ campaign runtime:                  │
 │ Decide(...) ─────┼───────►│ state machine,       │◄───────┤ load state, resolve environment,   │
 │ recommendations  │        │ limits, eligibility, │        │ enforce checks, write audit,       │
 └──────────────────┘        │ input derivation     │        │ dispatch through admission         │
                             └──────────────────────┘        └───────────────┬────────────────────┘
                                                                              │ admitAdvancedRun (existing)
                                                                              ▼
                                                                   advtool registry + runner
                                                                   (tool enablement, authorization,
                                                                    target gate, scope, egress,
                                                                    dedup, cancellation, audit)
```

Three consequences follow from that position, and every design decision below preserves them:

1. **Strategy recommendations are not authorization.** A `run` decision is only a candidate. Admission re-checks tool enablement, `RequiresAuthorization`, the target gate, scope, egress and ownership independently.
2. **Refusal is never re-routed.** A rejected operation produces an audit event and a synthetic in-memory rejection; it is not retried through the agent, the planner or a direct runner.
3. **No policy is relaxed for capability.** Hydra stays operator-only, Sliver/Empire/Metasploit/RouterSploit/Starkiller stay status-only, and masscan stays refused when `CAP_NET_RAW` is unavailable.

---

## 2. Components

| Layer | File | Lines | Responsibility |
| --- | --- | --- | --- |
| Pure policy | `strategy/executor.go` | 589 | Campaign state machine, limit defaults/validation, eligibility precedence, deterministic input derivation, synthetic rejection, event vocabulary |
| Server runtime | `server/execution.go` | 1099 | Loop, dispatch, supervised approval, pause/resume/cancel, recovery, audit/checkpoint writes, HTTP-safe campaign views |
| HTTP API | `server/execution_api.go` | 483 | Ten task-scoped routes plus agent-facing methods |
| Persistence | `db/execution.go` | 568 | Types, CAS transitions, usage/decision/run updates, event and checkpoint appends, recovery |
| Schema | `db/migrations/0015_autonomous_execution.sql` | — | Three additive tables, one partial unique index, widened `tool_runs.source` check |
| Agent surface | `server/execution_api.go`, `agent/advanced_tool.go` | — | `execution_status`, `execution_start_supervised`, `execution_control` actions |
| Dashboard | `web/src/components/execution-campaign-panel.tsx` | 936 | Overview, timeline, controls, transparency cards on `/function/strategy` |

`strategy/executor.go` has no database, network or process dependencies. Every rule in it is unit-testable without PostgreSQL, a binary or a target; the server adapter is the only place state is loaded or written.

---

## 3. One cycle

`runExecutionLoop` (`server/execution.go:364`) executes this sequence, once per loop iteration:

1. **Cycle guard.** More than 500 cycles without terminating fails the campaign (`executionCycleGuard`). This bounds a misbehaving decision source.
2. **Load the campaign.** Terminal, `paused`, `waiting_approval` and `stopping` states end the goroutine; the campaign is then driven only by an operator action or recovery.
3. **Enter running.** `created`/`ready` are promoted to `running` with a compare-and-set.
4. **Cancellation check.** A cancelled loop context terminates the campaign as `cancelled`.
5. **Wall-clock limit.** `DurationExceeded(started_at, now, max_duration_minutes)` terminates as `budget_exhausted` with `stop_limit=max_duration_minutes`.
6. **Task state.** Missing task → `failed`. Task paused (or the engine paused) → campaign `paused` with the reason "the task is paused…"; task pause and campaign pause remain separate concepts. Terminal task → `completed`.
7. **Strategy state.** No strategy → `failed`; read error → `paused`; a newer version is adopted and recorded on the campaign; a cancelled strategy terminates the campaign as `cancelled`.
8. **Decision input.** Build the strategy input from recorded target intelligence plus synthetic rejections reconstructed from `admission_rejected` events, then call `strategy.Decide`. `decision_generated` (and `operation_selected` for a run candidate) are appended.
9. **Apply the decision.** `paused` → pause; `stop` → `completed`, `cancelled` or `budget_exhausted` depending on strategy status and stop limit; `await_approval` (operator-only work remains) → record `approval_requested` and complete, because operator-only operations are never engine-dispatchable; `run` → dispatch (below).
10. **Dispatch.** Resolve the selection from the strategy plan, derive the input, build the eligibility environment, and evaluate `CheckEligibility`. Allowed candidates pass the supervised gate (if any) and a final fresh-state read, then `admitAdvancedRun(..., source="campaign")`. The admitted run is executed synchronously by `executeCampaignRun` through the existing `advtool.Runner`, finished by `finishAdvancedRun` (which records output as *observation*, not a confirmed finding), a checkpoint is saved, and the strategy is reassessed. A new strategy version is adopted with `strategy_reassessed`.

Dispatch is sequential within a campaign by construction: one goroutine, one in-flight run.

---

## 4. State machine

States (`db` CHECK constraint and `strategy/executor.go`):

```
created ─► running ─► waiting_approval ─► ready ─► running ─► … ─► completed
   │          │  ▲            │                                    cancelled
   │          │  └────────────┘ (resume / approval)                failed
   │          ├──► paused ──► ready (resume)                       budget_exhausted
   │          ├──► stopping ──► cancelled
   │          └──► cancelled / failed / budget_exhausted
   └──► failed (startup recovery of a never-started campaign)
```

Event → transition table (`execTransitions`):

| Event | Allowed from | To |
| --- | --- | --- |
| `start` | created, ready, paused | running |
| `approve` | waiting_approval | ready |
| `reject_approval` | waiting_approval | running |
| `pause` | created, ready, running, waiting_approval | paused |
| `resume` | paused | ready |
| `cancel` | created, ready, running, waiting_approval, paused, stopping | cancelled |
| `stop_request` | running, waiting_approval | stopping |
| `stopped` | stopping | cancelled |
| `budget` | running, waiting_approval | budget_exhausted |
| `fail` | created, ready, running, waiting_approval | failed |
| `complete` | running | completed |
| `recover_created` | created | failed |
| `recover_active` | running, stopping | paused |

`NextExecState` rejects unknown states, unknown events and any move the table does not allow. The database additionally enforces the legal state set and a partial unique index `uq_execution_campaign_active` so at most one live campaign exists per task; a second concurrent start fails atomically rather than racing two loops.

Persistence uses compare-and-set transitions (`TransitionExecutionCampaign(fromStates, to, …)`). Loop-driven pauses and terminations only accept `running`, so an operator pause, resume or cancel that landed first always wins.

---

## 5. Eligibility gate

`CheckEligibility` (`strategy/executor.go:363`) returns one of six dispositions. Precedence is deliberate: an operator-only or out-of-scope candidate is reported as such even when the environment is also broken.

| # | Check | Disposition | Code |
| --- | --- | --- | --- |
| 1 | `RequiresAuthorization` (Hydra, …) | operator_only | `operator_only` |
| 2 | task exists | pause | `task_missing` |
| 3 | task active | pause | `task_inactive` |
| 4 | campaign owns task | pause | `not_owned` |
| 5 | target assigned | pause | `target_missing` |
| 6 | target in task scope | pause | `out_of_scope` |
| 7 | target gate approved (when required) | pause | `gate_required` |
| 8 | tool enabled | pause | `tool_disabled` |
| 9 | tool healthy on host | pause | `tool_unavailable` |
| 10 | required privilege granted | **reject** | `privilege_unavailable` |
| 11 | egress allowed | pause | `egress_blocked` |
| 12 | input available | **reject** | `input_unavailable` |
| 13 | no equivalent run in flight | wait | `already_running` |
| 14 | operation not already completed | reject | `already_completed` |
| 15 | repeat count within limit | stop | `repeated_operation` |
| 16 | failure count within retries | stop | `retries_exhausted` |
| 17 | total operations within `max_operations` | stop | `budget_exhausted` |
| 18 | version operations within `max_operations_per_version` | stop | `budget_exhausted` |
| 19 | total operations within `max_budget` | stop | `budget_exhausted` |
| 20 | strategy depth remaining | stop | `depth_exhausted` |
| 21 | consecutive failures below limit | stop | `consecutive_failures` |

Mapping to campaign outcomes:

- `allow` — dispatch through admission.
- `reject` — `admission_rejected` event; the operation is skipped for the rest of the campaign via a synthetic rejection; no tool run is written. The loop continues with the next decision.
- `pause` — environment must change (scope, gate, tool state, egress, task state); the campaign parks in `paused` and only an operator resume continues it.
- `wait` — transient (equivalent run in flight); the loop sleeps 2 s and re-decides. Duplicate admitted runs are polled up to 5 minutes; if they are still running the campaign parks with `wait_timeout` recorded.
- `stop` — a campaign limit is exhausted; the campaign terminates (`budget_exhausted`, or `failed` for consecutive failures) with `stop_limit` set.
- `operator_only` — `approval_requested` is recorded with outcome `operator_only` and the campaign completes: the engine never dispatches it, in either mode.

The environment is a snapshot. Admission re-checks the target gate, scope, egress, enablement and authorization again at dispatch time; the two layers are intentionally redundant.

---

## 6. Limits

| Limit | Default | Range | Enforced by | Outcome when exceeded |
| --- | --- | --- | --- | --- |
| `max_operations` | 10 | 1–50 | Eligibility #17 (campaign counters) | `budget_exhausted`, `stop_limit=max_operations` |
| `max_operations_per_version` | 5 | 1–50 | Eligibility #18 (`usage.per_version`) | `budget_exhausted`, `stop_limit=max_operations_per_version` |
| `max_budget` | 10 | 1–50 | Eligibility #19 (same total counter as `max_operations`, independent bound) | `budget_exhausted`, `stop_limit=max_budget` |
| `max_depth` | 8 | 1–100 | Strategy `depth_left` at Decision time | `budget_exhausted`, `stop_limit=max_depth` |
| `max_duration_minutes` | 60 | 1–1440 | Wall-clock check at the top of every cycle | `budget_exhausted`, `stop_limit=max_duration_minutes` |
| `operation_timeout_seconds` | 0 (off) | 0–3600 | Per-run `context.WithTimeout`; 0 keeps the tool's own timeout | Run recorded as **failed** with "exceeded the campaign operation timeout…" |
| `max_retries` | 1 | 0–5 | Eligibility #16 (`failed` runs of this op in this campaign) | `budget_exhausted`, `stop_limit=max_retries` |
| `max_consecutive_failures` | 2 | 1–10 | Eligibility #21 (usage counter, reset only on completed) | **`failed`**, `stop_limit=max_consecutive_failures` |
| `max_repeated_operations` | 0 | 0–5 | Eligibility #15 (completed runs of this op) | `budget_exhausted`, `stop_limit=max_repeated_operations` |
| `max_parallel` | 1 | 1–4 | Persisted and validated; the loop dispatches one operation at a time, so it is a structural upper bound rather than a scheduler input | — |

Every limit is validated (`ValidateExecutionLimits`) before it is persisted; there is no "unlimited" value. Operators may tighten or raise limits mid-campaign (`PUT .../limits`), and the next cycle uses them. Changes are refused on terminal campaigns.

Failure accounting is strict: only `completed` increments `usage.completed` and clears the failure streak. Cancelled, failed, timed-out and rejected runs increment `usage.failed` and the streak, so an operator can never mistake a failed run for a successful assessment.

---

## 7. Supervised mode

Supervised dispatch is an **interrupt before admission**, not a second dispatch path:

1. After eligibility passes, the loop consults the in-memory approval slot for `campaign → (tool, operation)`.
2. Without an approval it persists the pending decision and transitions `running → waiting_approval` (`approval_requested` event), then exits.
3. `POST .../approve` accepts only in `waiting_approval`; the tool/operation must match the pending decision (a mismatch is a 409). It requires `approve` to be present.
4. `approve=false` transitions `waiting_approval → running`, appends `approval_rejected`, records a synthetic rejection for that operation, clears the pending decision and relaunches the loop. The campaign continues and re-decides; a rejection does not end it.
5. `approve=true` stores the approval (plus any operator-supplied input) **in memory only**, transitions `waiting_approval → ready` and relaunches the loop. The loop promotes `ready → running`, consumes the approval exactly once, re-runs eligibility with the supplied input, and dispatches through admission.

An approval by itself authorizes nothing: it cannot waive a campaign limit, cannot make an operator-only operation dispatchable, and cannot skip the target gate. Approval input is never written to the database, the event log or a checkpoint. When the operator cannot supply a required input, the approval still proceeds to a rejection, not to a guessed value.

`start` with the task's live campaign is refused (409); an approval for a different campaign of the same task is resolved by task id and refused as not found.

---

## 8. Pause, resume, cancel

| Action | Effect on future dispatch | Effect on the in-flight run |
| --- | --- | --- |
| Pause | Loop stops; state `paused`; no new decision is taken | **Not killed.** The run finishes and is recorded |
| Resume | State `ready`; loop relaunched; the next `Decide` revalidates everything | — |
| Cancel | State `cancelled`; loop stopped; hints and approvals dropped | Cancelled through the existing per-run cancel path (`advJobs().cancelRun` + `CancelToolRun`) |
| Task pause | Task-level pause parks the campaign with a reason; task resume does not auto-resume the campaign | Not killed |

Cancel is idempotent for a terminal campaign (returns an error naming the state). Operator transitions use CAS; the loop never overwrites a terminal or operator-chosen state.

```mermaid
stateDiagram-v2
    [*] --> created
    created --> running: start
    running --> waiting_approval: approval_requested
    waiting_approval --> ready: approve
    waiting_approval --> running: reject_approval
    waiting_approval --> paused: pause
    ready --> running: loop
    running --> paused: pause / eligibility pause
    paused --> ready: resume
    running --> stopping: stop_request
    stopping --> cancelled: stopped
    running --> completed: complete
    running --> cancelled: cancel
    running --> failed: fail / consecutive failures
    running --> budget_exhausted: budget
    created --> failed: recover_created
    running --> paused: recover_active (startup)
```

---

## 9. Checkpoints and crash recovery

- **Checkpoint per completed cycle** (`execution_checkpoints`): state, strategy version, usage, last decision, last event id, note. Append-only.
- **Atomic state and audit writes.** A completed/failed run's usage counter and its `operation_completed`/`operation_failed` event are written in one transaction, and every terminal transition commits together with its terminal event (`campaign_completed`, `campaign_cancelled`, `campaign_failed`, `budget_exhausted`). The campaign row and the append-only timeline therefore cannot disagree after a crash; the transaction never spans tool execution.
- **Startup recovery order** (`server/server.go:319`): `FailInterruptedToolRuns` first (the global rule that no queued/running run survives a restart), then `RecoverExecutionCampaigns`, both under the migration advisory lock. Recovery runs in one transaction with `FOR UPDATE`:
  - `running` / `stopping` → `paused` (an operator must resume; **nothing is dispatched at startup**).
  - `ready` (started/approved, but the process died before the loop reached `running`) → `paused`, so no campaign is left live without a loop.
  - `created` (never started) → `failed`.
  - Interrupted `tool_runs` are already failed by the global rule; the campaign records `campaign_recovered` with the previous state and the reconciled `current_run_id` status.
- **No blind redispatch.** Recovery does not replay the operation that may have partially executed. On resume the loop re-decides from the persisted strategy, run history and synthetic rejections; a completed equivalent run is detected by eligibility (`already_completed`) and admission dedup (`created=false`), and an in-flight equivalent is waited on or skipped.
- **Ambiguity is parked, not guessed.** If the strategy or intelligence cannot be read, the campaign pauses with the error instead of continuing.

---

## 10. Persistence model

Migration `0015_autonomous_execution.sql` is additive. No table is dropped, rebuilt or backfilled; migrations 0001–0014 and their checksums are untouched.

| Table | Purpose | Key constraints |
| --- | --- | --- |
| `execution_campaigns` | One row per campaign | FK `tasks` (cascade); state/mode CHECKs; partial unique index on live states per task; `current_run_id` → `tool_runs` (set null) |
| `execution_events` | Append-only audit log | FK campaign and task (cascade); `run_id` → `tool_runs` (set null); indexed by campaign and task, newest first |
| `execution_checkpoints` | Per-cycle snapshot | FK campaign and task (cascade) |

`tool_runs.source` was widened from `('dashboard','agent','system')` to include `'campaign'`. Existing rows remain valid.

Campaign-dispatched runs are ordinary `tool_runs`: same table, same admission, same dedup key (sha256 of tool/operation/input), same cancellation path, same findings/evidence linkage. The engine adds provenance, not a parallel record store.

Secrets: pending decisions and events carry tool ids, operation names, reasons and run ids. Operator input is held in memory and is never persisted. `reason`/`detail` are truncated and never populated with credentials, tokens or request bodies by the runtime.

---

## 11. Evidence and learning

A completed run is recorded as an **observation**. `operation_completed` and `evidence_updated` events are emitted, and `finishAdvancedRun` stores the run and extracts observations exactly as the dashboard path does. The engine never writes a finding; confirmation continues to require the existing verification/retest workflow. A tool's output is therefore never treated as a confirmed vulnerability.

After each cycle the loop calls `reassessStrategyAfterRun`. A new evidence digest can produce a new strategy version with `supersedes` and a diff reason; the campaign adopts the new version and appends `strategy_reassessed`. Duplicate operations are excluded via completed/running/rejected states, so the same tool is not blindly repeated; `max_repeated_operations` bounds intentional repetition.

---

## 12. Concurrency

- **One goroutine per campaign**, tracked in `executionRuntime.loops`. A resume/approve/relaunch request while the previous goroutine is unwinding sets `relaunch`; the goroutine starts the next loop on exit, so a live campaign is never left without a loop.
- **At most one live campaign per task** at the database level (partial unique index), independent of process count.
- **Sequential dispatch** inside a campaign.
- **Cross-process safety**: all state changes are CAS/conditional SQL; events and checkpoints are inserted unconditionally (append-only).
- Campaign loops derive from the server context, so a graceful stop asks them to cancel. A loop observes that between database operations and records `cancelled` ("the campaign was stopped") if it can still write before the store closes; `Server.Wait` drains agent engine tasks, not campaign loops, and `mgr.Close` follows, so a loop that loses that race leaves a non-terminal row that the next startup parks as `paused`. Both outcomes are safe: nothing is redispatched, and the operator resumes deliberately. A hard crash always takes the recovery path.

---

## 13. Agent surface

The agent can:
- read campaign status, limits, usage and recent events (`execution_status`);
- start a **supervised** campaign (`execution_start_supervised` — the mode is hard-coded, autonomous start is impossible from the agent);
- pause or cancel any live campaign, and resume only a **supervised** campaign (`execution_control`). Resuming an autonomous campaign — restarting operator-authorized autonomy — is refused; only the operator may do that.

The agent cannot start an autonomous campaign, cannot approve a pending operation, and cannot supply dispatch input. The loop enforces policy deterministically; the LLM never executes a shell command and never reaches the runner directly.

---

## 14. Failure behaviour

| Failure | Behaviour |
| --- | --- |
| Reasoning/strategy read error | Campaign pauses; last valid strategy is preserved; nothing is dispatched |
| Reasoning service produces no new version | Last strategy stays in force; the loop continues with it |
| Strategy disappears | Campaign fails (nothing left to execute) |
| Admission error (non-gate) | Candidate rejected with the error; loop re-decides |
| Target gate refusal at admission | Candidate rejected and campaign paused with the gate reason |
| Tool disabled/unavailable mid-campaign | Campaign pauses with the code; operator fixes the environment and resumes |
| Tool returns non-zero | Run recorded as failed (tolerant parsers may still complete); failure counters advance |
| Campaign timeout fires | Run recorded as failed with the campaign timeout message; failure counters advance |
| Equivalent run deduplicated | No duplicate dispatch; wait for the in-flight run or skip |
| Server restart | Interrupted runs failed globally; campaigns parked as paused; operator resumes |

---

## 15. Known limitations

1. **`max_parallel` is a structural bound.** The loop dispatches one operation at a time, so values above 1 do not create concurrency; they are validated and persisted but not used by a scheduler.
2. **Approvals live in memory.** A restart drops an unconsumed supervision approval (the campaign is parked, so the operator simply approves again). Inputs supplied with an approval are never persisted.
3. **Single-node loops.** Campaign goroutines run in the server process. The database enforces one live campaign per task, but a blue/green overlap would pause/relaunch rather than split work.
4. **Input coverage is deterministic but finite.** `DeriveInput` covers eight tool/operation pairs with recorded material; every other pair is `input_unavailable` and must be operator-supplied in supervised mode.
5. **No dashboard browser test in this milestone.** The panel was type-checked and built; it was not exercised in a live browser during automated validation.
6. **No live external tool execution was tested.** Execution tests use the real admission path, real PostgreSQL and the real runner with a controlled stub binary; see the test report for the exact distinction.

Deferred issues F1, F2 and F3 from the audit remain untouched.
