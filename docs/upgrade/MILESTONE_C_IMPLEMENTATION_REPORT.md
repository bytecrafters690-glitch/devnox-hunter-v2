# DEVNOX HUNTER — Controlled Autonomous Execution Engine

## Implementation Report (Milestone C)

Date: 2026-11-22
Baseline commit: `e01c41e`
Pre-implementation audit: `MILESTONE_C_PRE_IMPLEMENTATION_AUDIT.md`
Architecture: `MILESTONE_C_EXECUTION_ARCHITECTURE.md`
Test report: `MILESTONE_C_TEST_REPORT.md`
API reference: `MILESTONE_C_API_REFERENCE.md`
Deployment guide: `MILESTONE_C_DEPLOYMENT_MIGRATION_GUIDE.md`

---

## 1. Summary

Milestone C turns the Milestone B strategy engine's recommendations into controlled execution without creating a second execution system. The engine loads a strategy, asks the pure strategy package what may run next, resolves the recorded environment, and hands an eligible operation to **`admitAdvancedRun`** — the same function the dashboard and the agent use. Every existing control (tool enablement, `RequiresAuthorization`, target gate, scope, egress, ownership, dedup, cancellation) applies again at dispatch time.

Added: one additive migration, a pure policy package `strategy/executor.go`, a server runtime `server/execution.go`, ten task-scoped HTTP routes, three agent actions, and a dashboard panel on `/function/strategy`. Nothing was removed, reset, or relaxed. Deferred audit issues F1–F3 remain untouched.

---

## 2. Files added

| File | Lines | Purpose |
| --- | --- | --- |
| `strategy/executor.go` | 589 | Pure state machine, limits, eligibility, deterministic input derivation, synthetic rejection, event vocabulary |
| `strategy/executor_test.go` | 294 | 7 pure-policy tests |
| `db/migrations/0015_autonomous_execution.sql` | — | `execution_campaigns`, `execution_events`, `execution_checkpoints`; partial unique live-campaign index; widened `tool_runs.source` check |
| `db/execution.go` | 568 | Types, CAS transitions, usage/decision/run updates, append-only events/checkpoints, startup recovery |
| `db/execution_test.go` | 400 | 6 DB-backed persistence tests |
| `server/execution.go` | 1099 | Campaign loop, dispatch, supervised approval, pause/resume/cancel, recovery, views |
| `server/execution_api.go` | 483 | HTTP handlers and agent-facing methods |
| `server/execution_test.go` | 849 | 10 DB-backed server tests |
| `server/execution_scenarios_test.go` | 757 | 12 mandated-scenario tests (real admission + real runner + stub binary) |
| `web/src/components/execution-campaign-panel.tsx` | 936 | Overview, timeline, controls, transparency |

## 3. Files modified

| File | Change |
| --- | --- |
| `server/server.go` | Ten execution routes (`server.go:897-908`); startup recovery wiring (`server.go:319-327`, after `FailInterruptedToolRuns`) |
| `agent/advanced_tool.go` | `AdvancedExecutionEngine` interface, `execution_status` / `execution_start` / `execution_control` actions, description and schema enum |
| `db/migrate_test.go` | Expected embedded list now includes `0015_autonomous_execution.sql` |
| `web/src/app/(main)/function/strategy/page.tsx` | Mounts `<ExecutionCampaignPanel>` on the strategy page |
| `web/src/lib/api.ts` | Nine execution client methods |
| `web/src/lib/types.ts` | Campaign, event, limits and status payload types |
| `web/src/i18n/locales/tr.json` | Execution panel literal keys |
| `strategy/executor.go`, `server/execution.go` | `max_budget` enforcement and campaign-timeout attribution (see §6) |

Migrations 0001–0014, their checksums, encryption keys, registry entries and every existing route are unchanged.

---

## 4. Requirements delivered

### 4.1 Reuse of the existing execution path — implemented

`execDispatchDecision` (`server/execution.go:497`) calls `admitAdvancedRun(..., source="campaign")` after all checks. There is no alternative runner, no direct `exec.Command`, and no agent bypass. `executeCampaignRun` uses the same `advtool.Runner`, the same `StartToolRun`/`finishAdvancedRun` lifecycle, the same per-run cancel registry (`advJobs`) and the same work directory as the dashboard path. `Authorized` is passed as `false`, so even if an operator-only operation reached the runner it would be refused there too.

### 4.2 Lifecycle integration — implemented

Each loop cycle is `Strategy → Decision → Eligibility → Admission → Execution → Result → Evidence → Reassessment → Next Decision` (`server/execution.go:364-493`). A new strategy version produced by reassessment is adopted and audited (`strategy_reassessed`); a strategy read failure pauses the campaign and preserves the last valid strategy.

### 4.3 Execution modes and explicit start — implemented

- `supervised`: every candidate waits in `waiting_approval` for an operator decision.
- `autonomous`: dispatch proceeds without per-operation approval, but only after an explicit operator `start` with `authorize=true`, and only through all gates.
- The mode is persisted (`execution_campaigns.mode`) and cannot be changed on a live campaign.
- Startup never starts a campaign; there is no auto-start path. Existing tasks have no campaign.
- The agent can start **supervised only**; `execution_start` hard-codes the mode. Autonomous start is an operator HTTP action.

### 4.4 Eligibility failures — implemented

`CheckEligibility` returns `reject`, `pause`, `wait`, `stop` or `operator_only` with a stable code and reason. Every refusal appends an `admission_rejected` event (the append-only source of the in-memory synthetic rejection that stops re-selection), and **no `tool_run` row is fabricated**. `pause` parks the campaign until the environment changes and an operator resumes; `reject` continues to the next decision; `stop` terminates and names the limit. A rejected operation is never retried through another route.

### 4.5 Restricted tools — implemented, policy unchanged

- **Hydra** stays `RequiresAuthorization` with `AgentAllowed=false`. `CheckEligibility` short-circuits it to `operator_only` before any other check; the loop records `approval_requested` with outcome `operator_only` and completes the campaign. Strategy approval can never authorize it, and supervised approval cannot either.
- **Masscan** requires privilege. Without `CAP_NET_RAW` the candidate is `reject` (`privilege_unavailable`) with a reason that explicitly says no result is claimed. No capability is granted anywhere.
- **Sliver, Empire, Metasploit, RouterSploit, Starkiller** remain status/version-only in the registry; the engine cannot select a start/listener/payload operation because none is registered as executable. No listener, session, agent, payload or server is started by this milestone.
- No tool policy, registry flag or authorization default was weakened.

### 4.6 Limits — implemented and enforced

All ten limits are validated (`max_parallel` 1–4, `max_budget` 1–50, etc.), persisted as JSON, editable mid-campaign through `PUT .../limits`, and enforced per the table in the architecture document §6. Two enforcement points deserve explicit mention:

- **`max_budget`** was originally persisted but not consulted by `CheckEligibility`. It is now an independent stop bound on the same total-operation counter (`strategy/executor.go:434`), so an operator can set a budget below `max_operations` and the campaign stops at the lower value.
- **`operation_timeout_seconds`** wraps each run in `context.WithTimeout`. When that deadline fires the run is recorded as **failed** with "execution exceeded the campaign operation timeout of …s and was stopped" (`server/execution.go:763`), rather than inheriting the tool's own "timed out" message, so the audit names the limit the operator set.

Failure accounting is strict: only `completed` increments the success counter and resets the failure streak.

### 4.7 Adaptive execution — implemented

Evidence from a completed run is recorded as an **observation** (`evidence_updated`), never as a confirmed finding. Reassessment runs after every cycle and may produce a new strategy version. Duplicate completed/running operations are excluded from selection, so the same tool is not blindly repeated; `max_repeated_operations` bounds intentional repetition. A tool's output is never treated as a confirmed vulnerability: confirmation remains with the existing verification/retest workflow.

### 4.8 Persistent state machine — implemented

Ten states with a single transition table (`strategy/executor.go:64-123`); invalid transitions are rejected in code and by the database CHECK. Pause blocks new decisions; cancel goes through the existing per-run cancel path; resume re-validates everything. Task pause and campaign pause are separate: a paused task parks the campaign, and resuming the task does not silently resume the campaign.

### 4.9 Checkpoints and crash recovery — implemented

A checkpoint is written after every completed cycle. At startup, interrupted runs are failed globally and campaigns are parked (`running`/`stopping` → `paused`, never-started `created` → `failed`) inside one transaction with row locks. **Nothing is redispatched automatically.** Resume re-decides from persisted state; admission dedup and `already_completed` eligibility prevent replaying an operation that may have executed. The recovery event records the previous state and the reconciled run status.

### 4.10 Database — implemented, additive

`0015_autonomous_execution.sql` creates three tables and one partial unique index and widens `tool_runs.source`. No table is dropped, rebuilt or backfilled; existing rows are valid under the new check. Campaign runs are ordinary `tool_runs`. Secrets are not stored: approval input lives in memory; events carry ids, reasons and run references only.

### 4.11 Agent integration — implemented

The orchestrator enforces policy deterministically. The agent can read status, start a supervised campaign, pause or cancel any live campaign, and resume only a supervised one; it cannot resume an operator-authorized autonomous campaign, cannot approve, cannot supply dispatch input, cannot start autonomous mode, and never executes a shell command. Missing task context or an unwired engine produces an explicit error, not a degraded bypass.

### 4.12 Dashboard — implemented (compiled and type-checked, not browser-exercised)

`ExecutionCampaignPanel` on `/function/strategy` provides:

- **Autonomous execution** — state, mode, elapsed, operations remaining (the tighter of `max_operations`/`max_budget`), completed/failed/rejected, strategy version, authorization and campaign history.
- **Execution timeline** — the real `execution_events` feed with kind/outcome/reason, newest first.
- **Controls** — mode selection, start (requires the authorization checkbox), limits editing, pause/resume/cancel, and approve/reject of the pending decision.
- **Transparency** — limits, usage, skipped/unavailable plan operations, last decision, stop reason/limit and last error.

All data comes from the real API; there are no mock campaigns or fabricated results. The panel was exercised only through type-check, i18n and build validation in this milestone — no browser E2E run was performed.

### 4.13 Audit trail — implemented

Twenty-three stable event kinds; each row carries campaign, task, strategy version, tool/operation, optional run id, outcome, a ≤300-character reason and a ≤64 KiB JSON detail. Reasons and details never contain credentials, tokens or request bodies. Failures are recorded as failures; nothing is reported as success unless the runner returned `completed`.

### 4.14 Reasoning outage — implemented

A strategy read error parks the campaign (`paused`) with the error preserved; the last valid strategy and its decisions stay intact. Nothing is dispatched while the campaign is parked. A missing strategy fails the campaign (there is nothing to execute); cancellation of the strategy cancels the campaign.

---

## 5. Preservation statement

- Migrations 0001–0014 and their checksums are untouched; the runner aborts on any mismatch.
- No database reset, rebuild or backfill. No existing campaign, task, user, asset, finding, evidence or tool-run row is deleted or rewritten.
- No route removed. No mock data substituted. No capability granted. No tool policy relaxed.
- Audit issues **F1, F2 and F3 remain open and untouched**, as required.

---

## 6. Corrections made during implementation

| Finding | Fix |
| --- | --- |
| `max_budget` was persisted and validated but never consulted, so a budget below `max_operations` had no effect | Added an independent stop check in `CheckEligibility`, with `stop_limit=max_budget` and boundary tests |
| A campaign operation timeout surfaced the tool's generic "timed out" message, attributing the stop to the tool rather than the operator's campaign limit | The deadline is detected after the run and recorded as a failed run naming the campaign timeout |
| `remaining_operations` ignored `max_budget` | Displays the tighter of the two caps |
| Dead private fields/constants in the runtime (`rejected`, `executionCheckpointEvery`, unused approval timestamp) | Removed |

---

## 7. Tested vs not tested

Detailed evidence is in `MILESTONE_C_TEST_REPORT.md`. In summary:

- **Implemented and tested automatically**: state machine, limits (including boundary and duration), eligibility precedence, deterministic input, synthetic rejections, campaign lifecycle over HTTP, supervised gate, autonomous dispatch through admission, pause/resume/cancel, dedup, concurrent start, out-of-scope/gate/disabled-tool/privilege pauses, timeout attribution, recovery without redispatch, event history and append-only persistence.
- **Fixtures, not live tools**: server scenario tests use the real admission path, real PostgreSQL and the real runner, with a controlled stub binary that answers `--version` and sleeps on scans. This is explicitly a fixture; **no external tool ran against a live target**, no Docker build was executed in this milestone, and no browser end-to-end run was performed.
- **`max_parallel`** is validated and persisted but the loop is sequential, so it is a structural bound (documented limitation, not a scheduler).
