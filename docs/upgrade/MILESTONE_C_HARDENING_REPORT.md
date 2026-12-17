# DEVNOX HUNTER — Milestone C Hardening Report

**Date:** 2026-11-22
**Scope:** confirmed defects found by the deep audit of the Milestone C execution subsystem, plus the minimal fixes and regression tests applied.
**Constraint compliance:** additive, backward-compatible changes only. No migration was edited, no table was dropped or truncated, no database/volume was reset, no encryption key/JWT/config was touched, and no existing task, campaign, run, finding, evidence or credential was removed. No security restriction was weakened. F1/F2/F3 were not modified.

---

## 1. Change summary

| ID | Change | Files | Risk | Regression test |
| --- | --- | --- | --- | --- |
| H1 | Extract one shared run→finish lifecycle | `server/advanced_tools.go`, `server/execution.go` | Low (pure refactor) | Existing dashboard/agent/campaign tests |
| H2 | Atomically persist usage + completion event | `db/execution.go`, `server/execution.go` | Low (one transaction) | `TestExecutionUsageMatchesCompletionEvents`, `TestExecutionDurationLimitStopsCampaign` |
| H3 | Atomically persist terminal transition + terminal event | `db/execution.go`, `server/execution.go`, `server/execution_api.go` | Low | Duration/cancel/recovery scenarios |
| H4 | Discard an approval whose CAS lost | `server/execution.go` | Low | `TestExecutionApprovalDiscardedWhenTransitionLosesRace` |
| H5 | Refuse agent resume of an autonomous campaign | `server/execution_api.go`, `agent/advanced_tool.go` | Low | `TestExecutionAgentCannotResumeAutonomousCampaign` |
| H6 | Park `ready` campaigns on restart | `db/execution.go` | Low | `TestExecutionRecoveryParksReadyCampaign` |
| H7 | Deterministic input for `seclists/list` | `strategy/executor.go` | Low | `TestExecutionSeclistsListCampaignAndOrdinaryPaths` |
| H8 | Portable, AV-safe test tool stub (test-only) | `server/execution_scenarios_test.go`, `server/testmain_test.go` | None (tests) | Execution group 27/27 |

---

## 2. H1 — Single shared run→finish lifecycle

**Before:** the dashboard launcher, the agent runner and the campaign loop each contained a copy of:

```go
res := s.advtoolRunner(t).Run(ctx, req)
s.finishAdvancedRun(run.ID, runTask, res)
```

with small divergences (task id extraction, error reporting).

**After** (`server/advanced_tools.go:291`):

```go
func (s *Server) performAdvancedRun(ctx context.Context, t *Task, run *db.ToolRun, input json.RawMessage, authorized, fromAgent bool, adjust func(*advtool.Result)) advtool.Result {
	req := advtool.RunRequest{
		ToolID: run.ToolID, Operation: run.Operation, Input: input,
		WorkDir: s.advWorkDir(t), Config: s.advState(context.Background(), run.ToolID).Config,
		Enabled: true, Authorized: authorized, FromAgent: fromAgent,
	}
	res := s.advtoolRunner(t).Run(ctx, req)
	if adjust != nil {
		adjust(&res)
	}
	var runTask int64
	if run.TaskID != nil {
		runTask = *run.TaskID
	}
	s.finishAdvancedRun(run.ID, runTask, res)
	return res
}
```

- The dashboard (`launchAdvanced`) and agent (`RunAdvancedTool`) call it with `adjust=nil`; their start/error semantics are unchanged.
- The campaign (`executeCampaignRun`) calls it with an `adjust` hook that turns a deadline stop into a failed result naming the campaign operation timeout (`server/execution.go:746`).
- `Authorized`/`FromAgent` are still passed per caller, so authorization behaviour is identical.

**Why this is safe:** no new code path; the same runner and the same finish function. History and `tool_runs.source` attribution are untouched.

---

## 3. H2/H3 — Atomic state and audit writes

**Before:** separate statements created crash windows:

```go
_ = s.m.pg.SetCampaignUsage(ctx, c.ID, c.Usage)
s.execEvent(ctx, c, strategy.EventOperationCompleted, ...)   // separate insert
...
ok, _ := s.m.pg.TransitionExecutionCampaign(ctx, c.ID, from, to, ...)
s.execEvent(ctx, c, terminalEvent, ...)                      // separate insert
```

**After:** two new DB functions. Tool execution is never inside a transaction.

`db.SetCampaignUsageWithEvent` (`db/execution.go:423`):

```go
tx → UPDATE execution_campaigns SET usage=$2, updated_at=now() WHERE id=$1
   → INSERT execution_events (...)
   → COMMIT
```

`db.TransitionExecutionCampaignWithEvent` (`db/execution.go:361`):

```go
tx → UPDATE execution_campaigns SET state=$2 ... WHERE id=$1 AND state = ANY($from)
   → if RowsAffected == 0 { ROLLBACK; return false }
   → INSERT execution_events (...)
   → COMMIT
```

Call sites: campaign completion (`server/execution.go`), `execTerminate` (`server/execution.go:979`), `cancelExecutionCampaign` (`server/execution.go:250`). The event row is built once by `execEventRow` (`server/execution.go:917`) and reused by both the plain and the transactional paths.

**Guarantees now:** a campaign can no longer show `completed/failed` counters without the matching completion event, and cannot be terminal without its terminal event. `approve`/`pause` events remain follow-up writes but their durable source (pending decision / paused state) is intact.

**Tests:** `TestExecutionUsageMatchesCompletionEvents` asserts counters equal event counts; `TestExecutionDurationLimitStopsCampaign` asserts the `budget_exhausted` event is present immediately (no polling), which would fail if the event were still a separate write racing the test.

---

## 4. H4 — Approval cannot survive a lost CAS

**Before:** the approval was stored in memory, then the CAS to `ready` was attempted. If the CAS lost (operator paused/cancelled meanwhile), the stale approval remained and could be consumed by a later loop cycle.

**After** (`server/execution.go:327-341`): the stored approval is removed **only if it is still the exact approval this call wrote** (same tool, operation and byte-equal input), so a concurrent second approval is not clobbered:

```go
rt.mu.Lock()
if cur, exists := rt.approve[c.ID]; exists && cur.ToolID == ap.ToolID &&
	cur.Operation == ap.Operation && bytes.Equal(cur.Input, ap.Input) {
	delete(rt.approve, c.ID)
}
rt.mu.Unlock()
```

`TestExecutionApprovalDiscardedWhenTransitionLosesRace` forces the race and verifies the campaign parks without dispatching the approved operation.

---

## 5. H5 — Agent cannot resume operator-authorized autonomy

**Before:** `execution_control` accepted `resume` for any live campaign, so the agent could restart an autonomous campaign the operator had started and paused.

**After** (`server/execution_api.go:468-474`):

```go
case "resume":
	// Resuming an autonomous campaign is an operator decision: the agent may
	// pause or cancel, but it must never restart operator-authorized autonomy.
	if c.Mode == db.ExecutionModeAutonomous {
		return nil, errors.New("an autonomous campaign can only be resumed by the operator")
	}
	err = s.resumeExecutionCampaign(ctx, c, "agent")
```

The agent tool description (`agent/advanced_tool.go:88`) and the docs were updated to match. `TestExecutionAgentCannotResumeAutonomousCampaign` asserts the refusal and that the campaign stays paused; existing tests still confirm the agent can pause/cancel and resume a supervised campaign.

---

## 6. H6 — Park `ready` campaigns on restart

**Before:** recovery selected `created, running, stopping` only. A campaign in `ready` (the window between an approved start/resume and the loop's `running` transition) survived a restart as `ready` with no loop — it looked live but could never progress.

**After** (`db/execution.go:591-651`): the recovery query selects `state IN ('created','ready','running','stopping') FOR UPDATE`, and:

```go
case CampaignReady:
	to = CampaignPaused
	reason = "the server restarted before the campaign's execution loop started; an operator must resume"
```

`TestExecutionRecoveryParksReadyCampaign` seeds a `ready` row, runs recovery, and asserts `paused`, the reason, and the `campaign_paused` event with `previous_state: "ready"` (JSON-decoded, not substring-matched).

---

## 7. H7 — `seclists/list` deterministic input

**Before:** `strategy.DeriveInput` returned "input unavailable" for `seclists/list`, so an autonomous campaign could never dispatch the collection listing even though the operation needs no caller input.

**After** (`strategy/executor.go:485`):

```go
case "seclists/list":
	// The collection listing is a local read with no required input; the
	// runner still re-checks that the configured asset directory is readable.
	return encode(map[string]any{})
```

`TestExecutionSeclistsListCampaignAndOrdinaryPaths` proves both the campaign path and the ordinary dashboard path work through the real runner with a fixture directory.

---

## 8. H8 — Test-harness portability (test-only)

**Before:** the execution timeout/masscan tests copied the running test binary (`os.Executable()`) onto PATH under the tool's name. On this host, Windows Defender flagged that self-copy as `Potential unwanted software` (ThreatID 2147735503), quarantining `testssl.sh` and later blocking reads of `server.test.exe`, which produced false "version probe failed: timed out" pauses.

**After** (`server/execution_scenarios_test.go`): the helper compiles a tiny dedicated stub **once per test process**:

```go
const toolStubProgram = `package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	for _, a := range os.Args[1:] {
		if a == "--version" || a == "-version" {
			fmt.Println("devnox test tool stub 1.0")
			return
		}
	}
	time.Sleep(30 * time.Second)
}
`
```

- built with `go build -o stub`, `CGO_ENABLED=0`;
- copied under the tool name, with `.exe` on Windows (a PE must not masquerade as `.sh`);
- primed once (`--version`) before use so an on-access antivirus scan cannot consume the product's 10-second probe timeout.

The obsolete `ARTEX_TEST_EXEC_HELPER_MODE` branch in `server/testmain_test.go` was removed because nothing sets it any more.

**This changes no product behaviour and no assertion.** The tests still use the real admission path, the real runner, the real campaign loop and the real operation-timeout enforcement.

> Honesty note: this workaround exists because the host's antivirus treats a self-copying test binary as malware. It is not evidence of a product defect, and it is not claimed as such.

---

## 9. Documentation updated

| Document | Change |
| --- | --- |
| `MILESTONE_C_EXECUTION_ARCHITECTURE.md` | `ready → paused` recovery; new "atomic state and audit writes" bullet; precise shutdown-vs-recovery explanation; agent may resume only supervised campaigns |
| `MILESTONE_C_DEPLOYMENT_MIGRATION_GUIDE.md` | recovery now `running/stopping/ready → paused` |
| `MILESTONE_C_API_REFERENCE.md` | agent `resume` is refused for autonomous campaigns |
| `MILESTONE_C_IMPLEMENTATION_REPORT.md` | agent control wording matches the guard |
| `agent/advanced_tool.go` | tool description matches the guard |

---

## 10. What was deliberately not changed

- No migration, schema, index or checksum.
- No finding-admission logic; campaign runs never create findings.
- No eligibility precedence order; no limit thresholds or defaults.
- No registry authorization flags (`hydra` still `RequiresAuthorization`/`AgentAllowed:false`; `masscan` still `RequiresPrivilege`).
- No approval semantics: operator approval still supplies input only, never authorization.
- No task-scoped route or auth middleware.
- F1/F2/F3 code paths untouched.

---

## 11. Regression matrix

| Test | Verifies |
| --- | --- |
| `TestExecutionSeclistsListCampaignAndOrdinaryPaths` | H7 + shared lifecycle on both paths |
| `TestExecutionUsageMatchesCompletionEvents` | H2 |
| `TestExecutionDurationLimitStopsCampaign` | H2/H3 ordering without polling |
| `TestExecutionAgentCannotResumeAutonomousCampaign` | H5 |
| `TestExecutionApprovalDiscardedWhenTransitionLosesRace` | H4 |
| `TestExecutionRecoveryParksReadyCampaign` | H6 |
| `TestExecutionOperationTimeoutRecordsFailure` | H1 timeout attribution + H8 stub |
| `TestExecutionRefusesMasscanWithoutPrivilege` | H8 stub; privilege boundary unchanged |
| Full `TestExecution` group (27 top-level tests) | no regressions |
