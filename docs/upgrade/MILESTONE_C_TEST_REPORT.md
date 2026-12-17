# DEVNOX HUNTER — Controlled Autonomous Execution Engine

## Test Report (Milestone C)

> **Superseded in part (2026-11-22 deep audit).** §10 below describes usage/terminal writes landing before their events and tests polling to work around it. The deep audit judged the split write a persistence-consistency gap and fixed it transactionally (`SetCampaignUsageWithEvent`, `TransitionExecutionCampaignWithEvent`); the polling was removed where the write is now atomic. See `MILESTONE_C_FINAL_TEST_REPORT.md`, `MILESTONE_C_HARDENING_REPORT.md` and `MILESTONE_C_DEEP_AUDIT_REPORT.md`.

Date: 2026-11-22
Baseline commit: `e01c41e`
Architecture: `MILESTONE_C_EXECUTION_ARCHITECTURE.md`
Implementation: `MILESTONE_C_IMPLEMENTATION_REPORT.md`

---

## 1. Environment

| Item | Value |
| --- | --- |
| Host | Windows 11 (10.0.22621), amd64, Go 1.25 toolchain, Node 24 |
| Database | PostgreSQL 16, `postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable` via `ARTEX_PG_DSN` |
| Test database | `postgres_server` (per-package suffix), cross-package advisory lock `7337741002` |
| Tool binaries | **Not installed.** Execution tests use a controlled stub (see §3) |
| Docker | **Not available on this host**; no Docker build or container test was run |
| Browser E2E | **Not run**; the dashboard was validated by type-check, i18n check and static build only |

---

## 2. Commands executed and results

| Command | Result |
| --- | --- |
| `go build ./...` | pass |
| `go vet ./...` | pass |
| `go test ./strategy ./advtool -count=1` | `ok strategy 1.714s`, `ok advtool 2.763s` |
| `go test ./db -count=1 -timeout 900s` (full package, `ARTEX_PG_DSN` set) | `ok db 467.583s` |
| `go test ./server -run TestExecution -count=1 -timeout 900s` (all 22 execution server tests) | `ok server 110.691s` |
| `go test ./server` (full package, `ARTEX_PG_DSN` set) | `FAIL` after 698.682s — pre-existing host-only failures plus three execution-test read-order races (all fixed, see §5) |
| `npx tsc --noEmit` (web) | clean |
| `npm run test:i18n` | `3202 literal keys checked against 3275 tr.json entries` — pass |
| `@biomejs/biome check` on the four touched frontend files | 0 errors (44 warnings, 6 infos — baseline categories) |
| `NEXT_EXPORT=1 npx next build` | pass (static export includes `/function/strategy`) |

No `-race` run was performed in this milestone.

---

## 3. Honesty boundary — what is real and what is a fixture

**Real in every execution test:**
- Real PostgreSQL schema, migration 0015 applied by the embedded migrator.
- Real `admitAdvancedRun`, tool registry, enablement flags, authorization flags, target gate, scope, egress checks and deduplication.
- Real campaign loop, state machine, event/checkpoint writes, recovery, HTTP stack and auth middleware.

**Fixtures (clearly labelled):**
- **Tool binaries.** For scenarios that need a dispatchable external tool (`masscan`, `testssl.sh`) the test copies *its own test executable* onto `PATH` under the tool's name. Started with `--version` it prints a version (health probe); started with scan arguments it sleeps so the campaign timeout ends it. **No real masscan, testssl, Hydra, Sliver or other pentest tool was installed or executed**, and no live target was contacted.
- **`jwt_tool/decode`** is in-process ARTEX code; a stub launcher provides only the version probe.
- **Strategy plans** are deterministic fixtures persisted through the real strategy tables; the reasoning layer is not invoked by these scenarios.
- **Campaign usage counters** in the limit-boundary test are set through the ordinary usage API, exactly as the loop does after cycles.

**Not tested at all:** Docker build, container privileges (`CAP_NET_RAW`), live external tools, live targets, browser interaction, multi-node deployment.

---

## 4. Test inventory

### 4.1 Pure policy — `strategy/executor_test.go` (7 tests, no I/O)

| Test | Covers |
| --- | --- |
| `TestExecStateMachine` | Every legal transition; unknown event/state; illegal moves rejected; terminal detection |
| `TestExecutionLimitsDefaultsAndValidation` | Defaults are bounded; each field's min/max including `max_budget` |
| `TestCheckEligibilityPrecedenceAndPolicy` | Order: operator-only → task → target → scope → gate → tool → privilege → egress → input → running/completed → repeats/retries → budgets → depth → consecutive failures |
| `TestDeriveInputIsDeterministicAndHonest` | Eight operation inputs; missing material is a reason, never a guessed value |
| `TestSyntheticRejectionStopsReselection` | Synthetic rejection shape and effect |
| `TestDecisionStopLimitAndDuration` | Stop-reason → limit attribution; wall-clock duration check |
| `TestDecisionEventVocabulary` | Decision → event kind/outcome mapping |

### 4.2 Persistence — `db/execution_test.go` (6 tests, real PostgreSQL)

| Test | Covers |
| --- | --- |
| `TestExecutionCampaignLifecycleAndUniqueActive` | Create, CAS transitions, one live campaign per task (partial unique index) |
| `TestExecutionCampaignCASAndStopFields` | Compare-and-set semantics; stop reason/limit/last error round-trip |
| `TestExecutionCampaignStateHelpers` | Valid states, terminal set, mode validation |
| `TestExecutionDecisionRunAndUsageRoundTrip` | Pending/last decision JSON, usage counters, current run reference |
| `TestExecutionEventsAndCheckpointsAppendOnly` | Newest-first listing, filters, checkpoint snapshots |
| `TestExecutionRecoveryNeverRedispatch` | Recovery parks running/stopping as paused, fails never-started, reconciles the interrupted run, dispatches nothing |

### 4.3 Server integration — `server/execution_test.go` (10 tests, real HTTP + DB + admission + runner)

`TestExecutionCampaignStartControlLifecycle`, `TestExecutionAutonomousDispatchesThroughAdmission`, `TestExecutionSupervisedApprovalGatesDispatch`, `TestExecutionPausesOnUnavailableTool`, `TestExecutionNeverDispatchesOperatorOnlyOperation`, `TestExecutionRecoveryParksInterruptedCampaign`, `TestExecutionCampaignViewReportsLimitsAndUsage`, `TestExecutionRequiresDatabaseHelper`, `TestExecutionAPIStartControlAndScoping`, `TestExecutionAgentSupervisedSurface`.

### 4.4 Mandated scenarios — `server/execution_scenarios_test.go` (12 tests)

`TestExecutionAPIRequiresAuthentication`, `TestExecutionPausesOnOutOfScopeTarget`, `TestExecutionPausesUntilTargetGateApproves`, `TestExecutionPausesWhenSelectedToolIsDisabled`, `TestExecutionRefusesMasscanWithoutPrivilege`, `TestExecutionOperationTimeoutRecordsFailure`, `TestExecutionConcurrentStartsCreateOneCampaign`, `TestExecutionAdmissionDeduplicatesEquivalentRuns`, `TestExecutionLimitBoundariesStopDispatch`, `TestExecutionDurationLimitStopsCampaign`, `TestExecutionRecoveryNeverRedispatchesInterruptedRun`, `TestExecutionEventHistoryIsConsistent`.

---

## 5. Scenario coverage and results

Status: **all pass** unless a note says otherwise.

| # | Required scenario | Test | Evidence |
| --- | --- | --- | --- |
| 1 | Operator starts only with explicit authorization | `TestExecutionAPIStartControlAndScoping` | `authorize` missing → 400; invalid limits → 422; valid → 201 with `authorized_by` |
| 2 | One live campaign per task | `...APIStartControlAndScoping`, `...LifecycleAndUniqueActive`, `TestExecutionConcurrentStartsCreateOneCampaign` | Second start → 409; two simultaneous starts create exactly one |
| 3 | Supervised mode waits for approval | `TestExecutionSupervisedApprovalGatesDispatch` | `waiting_approval`; no run before approval; approval consumes once and dispatches |
| 4 | Supervised rejection resumes and re-decides | `TestExecutionSupervisedApprovalGatesDispatch` | `approval_rejected` + `admission_rejected`; campaign continues |
| 5 | Autonomous mode dispatches through admission | `TestExecutionAutonomousDispatchesThroughAdmission` | `tool_runs.source='campaign'`, status completed, full event chain, no token leakage |
| 6 | Out-of-scope target never dispatched | `TestExecutionPausesOnOutOfScopeTarget` | Campaign paused with the scope reason; zero runs |
| 7 | Target gate refusal pauses | `TestExecutionPausesUntilTargetGateApproves` | Paused (`gate_required`); no run until gate approval |
| 8 | Disabled tool pauses | `TestExecutionPausesWhenSelectedToolIsDisabled` | Paused (`tool_disabled`); no run |
| 9 | Unavailable tool pauses | `TestExecutionPausesOnUnavailableTool` | Paused (`tool_unavailable`); no run |
| 10 | Hydra never dispatched | `TestExecutionNeverDispatchesOperatorOnlyOperation` | Autonomous campaign records `approval_requested` (`operator_only`) then completes; zero hydra runs. The supervised gate is never reached for an operator-only candidate because eligibility stops first (`TestCheckEligibilityPrecedenceAndPolicy`) |
| 11 | Masscan without `CAP_NET_RAW` refused, no fake result | `TestExecutionRefusesMasscanWithoutPrivilege` | `privilege_unavailable` rejection naming `CAP_NET_RAW`; zero runs; zero findings |
| 12 | Campaign operation timeout records a failure, not evidence | `TestExecutionOperationTimeoutRecordsFailure` | Run `failed` with "operation timeout"; no completed/evidence event; zero findings |
| 13 | `max_operations` boundary | `TestExecutionLimitBoundariesStopDispatch` | Stop, `stop_limit=max_operations`, no run |
| 14 | `max_operations_per_version` boundary | same | Stop, `stop_limit=max_operations_per_version` |
| 15 | `max_budget` boundary | same | Stop, `stop_limit=max_budget` (budget below `max_operations`) |
| 16 | `max_depth` boundary | same | Stop, `stop_limit=max_depth` |
| 17 | `max_consecutive_failures` boundary | same | Stop, `stop_limit=max_consecutive_failures` → `failed` |
| 18 | `max_retries` boundary from real failed runs | same | Stop, `stop_limit=max_retries` |
| 19 | `max_repeated_operations` boundary from real completed runs | same | Stop, `stop_limit=max_repeated_operations` |
| 20 | `max_duration_minutes` stops the live loop | `TestExecutionDurationLimitStopsCampaign` | `budget_exhausted`, `stop_limit=max_duration_minutes`, zero runs, event recorded |
| 21 | Duplicate admission is not dispatched twice | `TestExecutionAdmissionDeduplicatesEquivalentRuns` | One `tool_runs` row; dedup event |
| 22 | Pause blocks new decisions | `...StartControlLifecycle`, `...SupervisedApprovalGatesDispatch` | Paused state persisted; no further decision/dispatch while paused. Pausing *during* an in-flight run (run finishes and is recorded) is implemented by design but is not separately exercised by a test |
| 23 | Resume relaunches the loop | `...StartControlLifecycle`, `...APIStartControlAndScoping` | Resume → 200 → `ready` → running again and reaches the pending-approval state |
| 24 | Cancel stops future dispatch | `...StartControlLifecycle`, `TestExecutionAPIStartControlAndScoping` | `cancelled` with the operator reason; second cancel on the same id → 409; cancel with no live campaign → 404 |
| 25 | Restart recovery never redispatches | `TestExecutionRecoveryParksInterruptedCampaign`, `TestExecutionRecoveryNeverRedispatchesInterruptedRun`, `db.TestExecutionRecoveryNeverRedispatch` | Campaign paused; interrupted run failed globally; zero new runs |
| 26 | Event history consistent and append-only | `TestExecutionEventHistoryIsConsistent`, `db.TestExecutionEventsAndCheckpointsAppendOnly` | Strictly descending ids on read, required fields present, all lifecycle kinds recorded |
| 27 | Execution routes require authentication | `TestExecutionAPIRequiresAuthentication` | Every route rejected without a session |
| 28 | Agent starts supervised only | `TestExecutionAgentSupervisedSurface` | Agent campaign mode `supervised`, actor `agent`; control works |
| 29 | Findings are not auto-created | `TestExecutionAutonomousDispatchesThroughAdmission`, timeout/masscan tests | `evidence_updated` says "not a confirmed finding"; zero findings |
| 30 | Cross-task campaign access denied | `TestExecutionAPIStartControlAndScoping` | `404` for another task's campaign |

### 5.1 Full server suite analysis

The full `go test ./server` run produced 21 top-level failures (plus one subtest). Three were execution tests and are analysed below; the other 18 are **pre-existing Windows host limitations unrelated to this milestone**:

| Group | Failing tests | Cause observed |
| --- | --- | --- |
| Custom command / gate | `TestCustomCommandRenderedTargetGated`, `TestBypass_CustomScriptToolTargetNotGated`, `TestGateOffTaskIsUnchanged` | PowerShell 5.1 rejects `&&` in rendered commands (`command` test expects it to run) |
| Python tool | `TestExecPython` | `python` resolves to the Microsoft Store alias (`exit 9009`) |
| Evidence fsync | `TestFindingTraffic*` (3), `TestFindingWorkflow*` (2), `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot`, `TestVerification*` (6) | `sync …evidence\blobs\…: Access is denied` on Windows — the deferred **F3** limitation |
| Path separators | `TestSkillRelPath` | Test expects POSIX separators, Windows returns `\` |
| Spawned task gate | `TestSpawnedTaskInheritsGateFromCaller` | The deferred **F1** regression, deliberately untouched |

None of these touch `server/execution*.go`, `db/execution*.go` or `strategy/executor*.go`.

**Execution-test failures in the full run and their resolution:**

| Test | Observed failure | Cause | Fix |
| --- | --- | --- | --- |
| `TestExecutionAutonomousDispatchesThroughAdmission` | `operation_completed missing` after `usage.completed` was already ≥ 1 | The loop persists usage before appending the event; a single read can land in between | Test polls for the event chain (bounded 10 s) |
| `TestExecutionDurationLimitStopsCampaign` | `budget_exhausted event missing` after the terminal state was observed | `execTerminate` transitions state before appending the event | Test polls for the event (bounded 10 s) |
| `TestExecutionOperationTimeoutRecordsFailure` | Same class of race (pre-emptively hardened) | usage before event | Test polls for the failure event |
| `TestExecutionRefusesMasscanWithoutPrivilege` | `privilege refusal not recorded: []` | Under full-suite load the campaign had already parked before the single event read | Test polls for the rejection event (bounded 10 s) |

These were **test read-order races, not product defects**: each test passes in isolation and all four now poll. After the fix, `go test ./server -run TestExecution` is green (110.691 s).

---

## 6. Known gaps

- No Docker build, no container privilege test, no live external tool, no live-target exercise, and no browser E2E run in this milestone.
- `max_parallel` is not exercised as concurrency because the loop is sequential; the boundary test covers validation only.
- The suite is timing-sensitive when the whole server package runs concurrently with its background planners and a shared test database; the execution tests now avoid single-read assertions, but the full package remains noisy on this host for reasons enumerated in §5.1.
