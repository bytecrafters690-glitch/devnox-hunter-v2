# DEVNOX HUNTER — Milestone C Deep Verification & Hardening Audit

**Date:** 2026-11-22
**Auditor role:** Senior Go backend engineer / application-security architect / QA automation / autonomous-execution auditor
**Scope:** the Milestone C controlled autonomous execution subsystem (migration `0015`, `strategy` decision engine, `server/execution*.go`, `db/execution.go`, execution APIs, agent surface, dashboard panel)
**Method:** independent source inspection plus execution against the real PostgreSQL schema and the real tool runner. Existing reports were treated as claims to verify, not evidence.

---

## 0. Verdict at a glance

| Area | Verdict | Basis |
| --- | --- | --- |
| Single execution pipeline (no second runner) | **PASS** | One admission function and one run→finish lifecycle shared by dashboard, agent and campaign (§2, §3) |
| Genuine in-process campaign execution | **PASS** | `seclists/list` and `jwt_tool/decode` dispatched through admission + real runner with `tool_runs`, events and checkpoints (§4) |
| State/event consistency | **PASS after fix** | Usage+completion event and terminal transition+terminal event now commit in one transaction; four regression tests (§5) |
| Security boundaries | **PASS after fix** | One escalation defect found and closed (agent could resume an autonomous campaign); all other boundaries hold (§6) |
| Limit enforcement (10 limits) | **PASS with documented reservation** | Nine limits enforced and tested; `max_parallel` is validated/persisted but intentionally not a scheduler (§7) |
| Startup / recovery / shutdown | **PASS after fix** | `ready` campaigns are now parked; recovery never dispatches; ordering documented (§8) |
| Host environment | **PARTIAL** | Full server suite has known Windows-only failures unrelated to Milestone C; Defender false positive on self-copied test binaries worked around in the harness only (§9) |
| Race detector | **NOT TESTED** | Host has no C compiler / cgo; `-race` cannot build (§9) |

**Bottom line:** the Milestone C execution chain is a single pipeline that reuses the existing admission and runner, enforces authorization and limits deterministically, and is now consistent between persisted state, usage counters and audit events. It is **not** declared production-ready by this audit: the remaining verdict depends on a clean host (Linux/Docker) test run and on the F1/F2/F3 items that are explicitly out of scope.

---

## 1. Environment and preservation

| Item | Value |
| --- | --- |
| OS | Windows 11 `10.0.22621`, amd64 |
| Go | `go1.26.10 windows/amd64` |
| Node / Next | Node `v24.18.0`, Next 16.4.6 |
| PostgreSQL | 16.15 at `127.0.0.1:5432` |
| Migrations | `0001`–`0015` applied; checksums unchanged (`0013 4de0f8d90859`, `0014 d6e6d3999c2e`, `0015 d1bfcf5f6938`) |
| Docker | not installed |
| Race detector | unavailable (`-race requires cgo`; no gcc) |

Preservation constraints honoured: no database reset, no volume removal, no table drop/truncate, no migration edits, no tests deleting existing data. Tests use per-package suffixed databases (`postgres_db`, `postgres_server`) and the working tree's existing tasks/campaigns were left intact. The changes in this milestone are additive: one new helper in `server/advanced_tools.go`, new DB functions in `db/execution.go`, one derive-input case, one agent-surface guard, test files, and documentation.

---

## 2. The execution chain, verified end to end

The campaign loop is the only new driver. It does not execute tools itself; it decides, checks eligibility, and then hands the candidate to the same admission path the dashboard and agent already use.

```
runExecutionLoop            server/execution.go:371
  └─ strategy.Decide        strategy/strategy.go:541      (pure, deterministic)
       └─ execEligibility   server/execution.go:786
            └─ CheckEligibility  strategy/executor.go:363  (21-step precedence)
       └─ execDispatchDecision  server/execution.go:504
            ├─ strategy.DeriveInput      strategy/executor.go:471
            ├─ pre-dispatch state re-read server/execution.go:616
            ├─ admitAdvancedRun          server/advanced_tools.go:246  (the only admission)
            │    └─ CreateToolRun / dedup (tool_runs.source='campaign')
            ├─ executeCampaignRun        server/execution.go:746
            │    └─ performAdvancedRun   server/advanced_tools.go:291
            │         ├─ advtoolRunner(t).Run(...)   (real tool execution)
            │         └─ finishAdvancedRun           server/advanced_tools.go:338
            ├─ completion counters + operation_completed event  (one transaction)
            ├─ strategy reassessment → SetCampaignDecision       server/execution.go:561
            └─ checkpoint per cycle                              server/execution.go:939
```

### 2.1 There is no second pipeline

`admitAdvancedRun` is called from exactly four places (`grep -rn "admitAdvancedRun(" server/*.go`):

| Caller | Line | Source |
| --- | --- | --- |
| Dashboard task-scoped run | `server/advanced_tools.go:511` | `dashboard` |
| System-level run (no task) | `server/advanced_tools.go:543` | `system` |
| Agent `action=run` | `server/advanced_tools.go:719` | `agent` |
| Campaign loop | `server/execution.go:626` | `campaign` |

The runner itself is invoked in exactly one place (`performAdvancedRun`, `server/advanced_tools.go:297`), and `finishAdvancedRun` likewise. A campaign therefore cannot bypass admission, the target gate, tool authorization or health checks.

### 2.2 Ordering guarantees that matter

- Eligibility precedes admission. `execDispatchDecision` refuses `operator_only`, scope, gate, disabled/unhealthy tool, privilege, egress and missing input **before** a `tool_runs` row exists (`server/execution.go:515-554`).
- The authoritative campaign state is re-read immediately before admission (`server/execution.go:616-622`) so an operator pause/cancel that landed during a slow health probe or gate check wins.
- Approval never short-circuits eligibility: after an operator supplies input, `execEligibility`/`CheckEligibility` run again and every post-input limit is re-evaluated (`server/execution.go:584-608`).
- Admission is called with `Authorize` unset for the campaign (`server/execution.go:626-628`), so an operation whose registry entry has `RequiresAuthorization` still cannot run even if it somehow reached admission; the eligibility `operator_only` disposition stops it earlier.

---

## 3. Shared run→finish helper — duplication answer

**Finding:** three copies of the same "run the tool, then persist the result" wrapper existed (dashboard launcher, agent runner, campaign loop).

**Resolution (no behaviour change):** a single `performAdvancedRun` (`server/advanced_tools.go:291`) now owns the `Runner.Run` → `finishAdvancedRun` sequence. Each caller keeps its own start semantics and error reporting:

- `launchAdvanced` still starts the run row and executes asynchronously (`server/advanced_tools.go:310-329`);
- `RunAdvancedTool` still starts synchronously and returns the result (`server/advanced_tools.go:700`);
- the campaign still starts through admission and passes an `adjust` hook used only to attribute a deadline stop to the campaign operation timeout.

Authorization (`authorized`, `fromAgent`), `tool_runs.source`, and history/attribution are passed through unchanged. Regression coverage: the existing dashboard/agent/campaign tests plus the new campaign tests in §4 and §5 all exercise the shared helper.

---

## 4. Genuine in-process campaign execution

These tests use the real PostgreSQL schema, the real admission path, the real runner and real `tool_runs` rows. The only injected pieces are the fixtures (a temporary SecLists directory, a JWT launcher stub) — no external pentest tool is installed and no live target is contacted.

### 4.1 `seclists/list`

`TestExecutionSeclistsListCampaignAndOrdinaryPaths` (`server/execution_hardening_test.go`):

- creates a temporary collection directory and enables the tool with `root_dir`;
- runs an **autonomous** campaign whose strategy selects `seclists/list`;
- asserts one `tool_runs` row with `source='campaign'` and status `completed`, a summary containing the discovery counts;
- asserts `operation_completed` and `evidence_updated` events and a per-cycle checkpoint;
- then runs the **ordinary dashboard path** (`POST /api/tasks/{id}/advanced-tools/seclists/run`) and asserts that path also completes.

This closed the only deterministic-input gap found: `strategy.DeriveInput` had no `seclists/list` case, so a campaign could never dispatch an operation that needs no input (`strategy/executor.go:485`).

### 4.2 `jwt_tool/decode`

Covered by `TestExecutionAutonomousDispatchesThroughAdmission`, `TestExecutionSupervisedApprovalGatesDispatch` and `TestExecutionAPIStartControlAndScoping` (stubbed JWT launcher):

- the operation is admitted (`admission_accepted` with a `run_id`), dispatched (`operation_dispatched`), executed by the runner, finished (`operation_completed`), and the run is visible in `tool_runs` with `source='campaign'`;
- supervised mode parks at `waiting_approval` and dispatches only after approval; rejection records a synthetic rejection and re-decides;
- a gate/scope/disabled-tool refusal produces a pause with the domain reason and **no** `tool_runs` row.

---

## 5. State and event persistence consistency

### 5.1 Defect found

Before this audit, the loop used separate statements:

1. `SetCampaignUsage(...)`, then `RecordExecutionEvent(operation_completed, ...)`;
2. `TransitionExecutionCampaign(terminal)`, then `RecordExecutionEvent(terminal, ...)`.

A crash between the two statements left counters with no matching event, or a terminal campaign with no terminal event — an audit-integrity gap. The earlier tests "hid" part of this with polling, which cannot fix a lost write.

### 5.2 Fix

- `db.SetCampaignUsageWithEvent` (`db/execution.go:423`) updates the usage JSONB and inserts the event in **one transaction**.
- `db.TransitionExecutionCampaignWithEvent` (`db/execution.go:361`) performs the conditional CAS and inserts the event **only if the CAS won**, in one transaction.
- Tool execution is never inside a transaction: `executeCampaignRun` runs outside; the paired write happens at completion.
- Both functions accept an `ExecContext`/`QueryRowContext` interface (`campaignExecer`, `db/execution.go:334`) so the same SQL serves the pool and the transaction.

### 5.3 Resulting invariants (and what remains separate)

| Invariant | Status |
| --- | --- |
| `usage.operations` increment and `admission_accepted` (accepted) | separate writes, but accepted event is written after the run row exists; counters are for completed/failed only at completion |
| `usage.completed/failed` and `operation_completed/operation_failed` | **atomic** (single transaction) |
| terminal state and terminal event (`campaign_completed/failed/cancelled/budget_exhausted`) | **atomic** (single transaction) |
| pause transition and `campaign_paused` | transition first, event after; a pause is idempotent and recoverable |
| `evidence_updated` | emitted by the tool layer after completion; still a follow-up write (documented) |
| `approval_requested` | emitted after the CAS to `waiting_approval`; the pending decision row is the durable source |

### 5.4 Regression tests

- `TestExecutionUsageMatchesCompletionEvents` (`server/execution_hardening_test.go`) — counters equal the number of completion/failure events after a mixed autonomous run.
- `TestExecutionDurationLimitStopsCampaign` — now asserts the `budget_exhausted` event is present **without polling**, because it commits with the terminal state.
- `TestExecutionApprovalDiscardedWhenTransitionLosesRace` — a stored approval is discarded when the CAS loses, so it can never be consumed later.
- `TestExecutionRecoveryParksReadyCampaign` — a `ready` campaign is parked at startup (see §8).

---

## 6. Security boundaries

| Boundary | Verified behaviour | Evidence |
| --- | --- | --- |
| Autonomous start needs explicit operator authorization | Start rejects without `authorize=true` | `server/execution.go:105`; `TestExecutionAPIStartControlAndScoping` (400) |
| Agent cannot start autonomous | Agent interface only offers supervised start; mode is hard-coded | `server/execution_api.go:429-443`; `agent/advanced_tool.go:226-238`; `TestExecutionAgentSupervisedSurface` |
| Agent cannot approve | No approve action exists in the agent tool enum | `agent/advanced_tool.go:92`; approval is an operator HTTP route only (`server/server.go:908`) |
| Agent cannot resume operator-authorized autonomy | **Fixed** — refuse resume for autonomous campaigns | `server/execution_api.go:468-474`; `TestExecutionAgentCannotResumeAutonomousCampaign` |
| Hydra is never autonomously dispatched | Registry marks `RequiresAuthorization`, `AgentAllowed:false`; eligibility refuses operator-only in both modes | `advtool/registry.go:351`; `strategy/executor.go:368`; `TestExecutionNeverDispatchesOperatorOnlyOperation` |
| Approval never bypasses tool authorization | Campaign admission passes `Authorize` unset; operator-only stops before approval | `server/execution.go:626`; `admitAdvancedRun` `server/advanced_tools.go:260` |
| Masscan is never auto-elevated | Registry marks `RequiresPrivilege`; admission/runner refuse without capability | `advtool/registry.go:319-320`; `TestExecutionRefusesMasscanWithoutPrivilege` |
| Out-of-scope target never dispatched | Scope/gate refused before a run row | `TestExecutionPausesOnOutOfScopeTarget`, `TestExecutionPausesUntilTargetGateApproves` |
| Tool output never auto-confirms a finding | Campaign records runs/events only; finding admission is unchanged | `server/execution.go` writes no findings; `execFindingsForTask` asserts 0 after refusals |
| No credentials/tokens in events/logs | Event rows carry ids, reasons, `input_supplied` boolean, never input | `server/execution.go:917-937`; `TestExecutionUsageMatchesCompletionEvents`/API view |
| Cross-task campaign access denied | Campaign id is resolved under the task; other task gets 404 | `TestExecutionAPIStartControlAndScoping` (cross-task case) |
| Auth on every execution route | Registered behind `requireAuth` middleware | `server/server.go:1164` wraps `mux` (`api := s.cors(s.requireAuth(mux))`), routes at `server/server.go:899-908` |

---

## 7. Limits

| Limit | Enforced at | Test |
| --- | --- | --- |
| `max_operations` | eligibility (`strategy/executor.go`) | `TestExecutionLimitBoundariesStopDispatch/max_operations` |
| `max_operations_per_version` | eligibility, per strategy version | `…/max_operations_per_version` |
| `max_parallel` | validated 1–4, persisted, **not used by a scheduler** (sequential dispatch) | documented in architecture §15; no concurrency claim |
| `max_depth` | campaign depth counter vs strategy depth | `…/max_depth` |
| `max_duration_minutes` | wall clock in the live loop | `TestExecutionDurationLimitStopsCampaign` |
| `operation_timeout_seconds` | `context.WithTimeout` around the run | `TestExecutionOperationTimeoutRecordsFailure` |
| `max_retries` | recorded failed attempts for the operation | `…/max_retries` |
| `max_consecutive_failures` | eligibility streak counter | `…/max_consecutive_failures` |
| `max_repeated_operations` | recorded completed+failed attempts | `…/max_repeated_operations` |
| `max_budget` | effective operation budget = min(`max_operations`, `max_budget`) | `…/max_budget` |

Stops persist the limit name and a reason, transition to `budget_exhausted` (or `failed` for the consecutive-failure limit), and dispatch nothing at the boundary — each boundary subtest asserts zero `tool_runs`.

**`max_parallel` honesty note:** no concurrency is claimed. Values above 1 are structural bounds only; the loop dispatches one operation at a time.

---

## 8. Startup, recovery, shutdown ordering

- Startup sweep order (`server/server.go:313-327`): interrupted jobs → `FailInterruptedToolRuns` → `recoverExecutionCampaigns`. A reconciled run has its final status before campaigns are parked.
- `RecoverExecutionCampaigns` (`db/execution.go:591`) selects `created, ready, running, stopping` `FOR UPDATE` in one transaction and:
  - `created` → `failed` ("never started");
  - `running` / `stopping` → `paused` (operator must resume);
  - `ready` → `paused` (**fixed defect**: this window previously stranded a campaign that looked live but had no loop);
  - terminal/paused states are untouched.
- **No auto-start:** recovery never calls `launchExecutionLoop`. Nothing redispatches.
- **No blind redispatch:** the interrupted run is failed by the sweep; on resume the loop re-decides from the persisted strategy, run history and synthetic rejections; duplicates are caught by eligibility (`already_completed`) and admission dedup (`created=false`). `TestExecutionRecoveryNeverRedispatchesInterruptedRun` asserts zero new runs.
- **Shutdown vs recovery:** campaign loops derive from the server context, so a graceful stop cancels them. `Server.Wait` drains engine tasks, **not** campaign loops; a loop that loses the race to `mgr.Close` leaves a non-terminal row that the next startup parks as `paused`. Both outcomes are safe (no redispatch); a hard crash always takes the recovery path. The architecture document now states this precisely.

---

## 9. Test environment findings (not product defects)

### 9.1 Full server suite (Windows host)

Bootstrapping and all non-Milestone-C failures are reproducible host limitations:

| Failure class | Tests | Cause |
| --- | --- | --- |
| PowerShell 5.1 rejects `&&` | `TestCustomCommandRenderedTargetGated`, `TestGateOffTaskIsUnchanged` | host shell, not product |
| Store Python alias (exit 9009) | `TestExecPython`, `TestBypass_CustomScriptToolTargetNotGated` | no real Python on PATH |
| Evidence fsync "Access is denied" | 12 `TestFindingTraffic*`, `TestVerification*`, `TestFindingWorkflow*`, `TestTaskArchiveRestore*` | Windows fsync semantics (F3, out of scope) |
| Windows path separator expectation | `TestSkillRelPath` | test expectation is POSIX |
| Spawned-task gate inheritance | `TestSpawnedTaskInheritsGateFromCaller` | F1, out of scope |
| AV false positive | masscan/timeout execution tests | Defender ThreatID 2147735503 flagged the self-copied test binary and its `.sh`-named copy |

### 9.2 Windows Defender false positive

At 01:41–01:42 the host's Defender flagged `server.test.exe` and a stub copy named `testssl.sh` (ThreatID 2147735503), then blocked subsequent builds/reads of the test binary. This is environmental: the test harness copied the ~40 MB test binary onto PATH under tool names, which matches a self-replication heuristic.

**Harness-only fix (no product code):** `installExecToolStub` now compiles a tiny purpose-built stub program (`server/execution_scenarios_test.go`), copies that, names it with the platform executable extension on Windows, and primes it once before use. The removed `ARTEX_TEST_EXEC_HELPER_MODE` branch in `server/testmain_test.go` was the old self-copy mechanism and is gone. What the tests verify is unchanged.

### 9.3 Race detector and Docker

- `-race`: **NOT TESTED**. `go test -race` fails with `-race requires cgo`; the host has no C compiler.
- Docker/container run: **NOT TESTED**. `docker` is not installed.
- Browser E2E: **NOT TESTED** in this audit (no embedded UI build and no provisioned live stack were stood up). The panel is TypeScript-clean and Next builds; that is not the same as browser verification and is not claimed as such.

---

## 10. Defects found in this milestone

| ID | Severity | Defect | Status |
| --- | --- | --- | --- |
| D1 | Medium | Agent could `resume` an operator-authorized **autonomous** campaign | fixed (`server/execution_api.go:468-474`) |
| D2 | Medium | An approval stored in memory before the CAS could survive a lost race and be consumed later | fixed (`server/execution.go:327-341`) |
| D3 | Medium | A campaign left in `ready` at restart was never parked and had no loop | fixed (`db/execution.go:627-629`) |
| D4 | Medium | Usage counters committed before their event (crash window) | fixed (`SetCampaignUsageWithEvent`) |
| D5 | Medium | Terminal state committed before the terminal event (crash window) | fixed (`TransitionExecutionCampaignWithEvent`) |
| D6 | Low | `seclists/list` had no deterministic campaign input | fixed (`strategy/executor.go:485`) |
| D7 | Structural | Three copies of the run→finish wrapper | consolidated (`performAdvancedRun`) |
| D8 | Test-only | Windows harness stub naming/self-copy triggered Defender | fixed (`execution_scenarios_test.go`) |

Details, before/after and regression tests are in `MILESTONE_C_HARDENING_REPORT.md`.

---

## 11. Out of scope / deferred

- F1 spawned-task gate inheritance, F2 MCP DNS-rebinding/SSRF checks, F3 evidence fsync on Windows: explicitly excluded from this milestone; host failures recorded, code untouched.
- Live-tool execution against real targets: not performed (no Docker, no installed tools, no authorized target).
- `max_parallel` scheduling: deliberately reserved, not implemented (documented, not claimed).

---

## Appendix — source map

| Concern | File:line |
| --- | --- |
| Campaign loop | `server/execution.go:371` |
| Decision | `strategy/strategy.go:541` (called `server/execution.go:453`) |
| Eligibility precedence | `strategy/executor.go:363` |
| Dispatch + admission | `server/execution.go:504`, `:626` |
| Admission | `server/advanced_tools.go:246` |
| Shared lifecycle | `server/advanced_tools.go:291` |
| Campaign run | `server/execution.go:746` |
| Paired transitions | `db/execution.go:334`, `:361`, `:423` |
| Recovery | `db/execution.go:591`, wired `server/server.go:327` |
| Agent guard | `server/execution_api.go:429`, `:454`, `:471` |
| Agent tool surface | `agent/advanced_tool.go:88-98`, `:213-250` |
| Routes | `server/server.go:899-908` |
| Registry policy | `advtool/registry.go:319`, `:351` |
