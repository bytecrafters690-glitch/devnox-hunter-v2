# DEVNOX HUNTER — Autonomous Tool Selection & Adaptive Chaining: Test Report

Date: 2026-11-21
Host: Windows 11, Go 1.26.10, Node 24, PostgreSQL 16 at `127.0.0.1:5432`.
All Go tests that persist runs used:

```
ARTEX_PG_DSN='postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable'
```

## 1. Commands executed and results

| Command | Result |
|---|---|
| `gofmt -l advtool server agent` | no output |
| `go build ./...` | success |
| `go vet ./server/ ./advtool/ ./agent/` | success |
| `go test ./advtool/ -count=1` | **ok** (0.18 s) — all 9 planning tests |
| `go test ./server/ -run 'TestAdvanced\|TestStarkiller\|TestTaskAdvancedPlan\|TestTargetGate\|TestCreateTaskAcceptsTargetGate\|TestCoreTaskLifecyclePG' -count=1` (with DSN) | **ok** (28.5 s) — includes all pre-existing advanced-tool tests plus the 5 new plan tests |
| `go test ./agent/ -count=1` | **1 pre-existing failure**: `TestOpenScanOutputConfinement` — Windows does not grant the symlink privilege ("A required privilege is not held by the client"); unrelated to this change |
| `npx tsc --noEmit` (web) | success |
| `npm run test:i18n` | **2989 literal keys checked against 3053 tr.json entries** — success |
| `npx biome check` on the three modified frontend files | no errors (6 pre-existing warnings/infos in untouched code) |
| `NEXT_EXPORT=1 npx next build` | success; `/system/advanced-tools` prerendered |

`npm run build:static` cannot run through npm on this Windows shell because the
script uses POSIX `NEXT_EXPORT=1`; the equivalent direct invocation above
performed the real static build.

## 2. The nine required planner scenarios

Pure-engine tests in `advtool/plan_test.go`:

| # | Required scenario | Test | What is asserted |
|---|---|---|---|
| 1 | Different target profiles → different selections | `TestDifferentProfilesDifferentSelections` (:35) | WordPress, API, binary and dependency profiles produce ≥3 distinct selections |
| 2 | Irrelevant tools skipped with a reason | `TestIrrelevantToolsSkippedWithReason` (:95) | ghidra/osv/hydra are skipped with reasons and every registry tool is accounted for |
| 3 | New results change the next selection | `TestNewResultsChangeNextSelection` (:123) | completed nuclei is not reselected; kiterunner remains |
| 4 | Failed tools trigger alternative decisions | `TestFailedToolChangesDecision` (:144) | one failure lowers the score and adds a retry reason; two failures skip it while an alternative remains |
| 5 | Duplicate execution prevented | `TestDuplicateExecutionPrevented` (:189) | completed/running/queued operations are all skipped |
| 6 | Budget and depth limits | `TestBudgetAndDepthLimits` (:204) | `Budget=1` truncates; depth ≥ max stops the chain |
| 7 | Operator-only tools never selected | `TestOperatorOnlyNeverSelected` (:237) | hydra is never selected, masscan is privilege-blocked, guidance is present |
| 8 | Planner and worker share history | `TestPlannerWorkerShareHistory` (:259) | identical shared history yields identical plans and differs from an empty history |
| 9 | Complete decision cycle terminates | `TestDecisionCycleTerminates` (:275) | plan → execute first → append completed → re-plan; no duplicate operations; a stop reason appears |

## 3. Server/agent integration scenarios

`server/advanced_plan_test.go` (PG-backed, real mux and real auth):

| Test | Scenario | Assertion |
|---|---|---|
| `TestTaskAdvancedPlanEndpoint` | Dashboard API | 200 with plan/shape; hydra never selected; unknown task → 404 |
| `TestAdvancedPlanFlagsOperatorAndPrivilegeTools` | Operator-only autonomy | hydra is `operator_only` with a reason; masscan is `blocked` + `requires_privilege`; neither reaches `selected` |
| `TestAdvancedPlanAndHistoryShareTaskRuns` | Planner/worker history | a run dispatched through `RunAdvancedTool` appears in `AdvancedHistory` and is skipped as "already completed" in the next plan |
| `TestAdvancedRunTargetGateBlocksUnapprovedHost` | Target gate | a task with the gate on and a block rule refuses an unapproved host, the error names the gate, and **no run row is persisted** |
| `TestAdvancedToolSchemaAdvertisesPlanActions` | Existing DB upgrade | the stored `advanced_tool` schema advertises `list, health, run, plan, history` |

Pre-existing tests that continue to pass in the same run:

- `TestAdvancedToolsRequireAuth` — every advanced-tool route returns 401 without a token.
- `TestAdvancedToolsCatalogDefaultsEnabled` — 14 tools enabled by default; hydra `agent_allowed=false` and `requires_authorization=true`; unknown tool 404.
- `TestAdvancedToolConfigValidation` — unknown/newline config refused; disabling refuses runs.
- `TestAdvancedToolRunPolicyRefusals` — hydra without `authorize`, global network runs and invalid input are refused without persisting a run.
- `TestAdvancedToolJWTDecodeRun` — native JWT decode completes and the raw token is not persisted.
- `TestStarkillerLaunchTicketAndSession` — one-time ticket, HttpOnly session, replay refused.
- `TestAdvancedAgentInterfaceRefusesOperatorOnly` — the agent-facing interface refuses a hydra run and an unknown health probe.
- `TestTargetGateLiveSwitch`, `TestCreateTaskAcceptsTargetGate`, `TestCoreTaskLifecyclePG`.

## 4. Scenario coverage summary

| Requirement | Covered by | Status |
|---|---|---|
| Different profiles → different selection | pure tests | tested |
| Irrelevant tools skipped | pure test + plan API | tested |
| New findings change the next selection | pure test | tested |
| Failed tools → alternative | pure test | tested |
| Duplicate prevention | pure test + DB admission | tested |
| Budgets/depth limits | pure test | tested |
| Target gate blocks unapproved targets | server PG test | tested |
| Operator-only cannot be autonomous | pure + server + pre-existing agent tests | tested |
| Planner/worker share history | pure + server PG tests | tested |
| Full deterministic cycle | pure test | tested |

## 5. Not run / unverified

- **No live tool execution.** Docker is not available on this host and the 14
  binaries are not installed locally, so a real nuclei/kiterunner/testssl run
  against a lab target was not performed. The planning engine does not depend
  on binaries (it is pure), and the runtime execution path was not modified.
- **No browser E2E click-through.** The page was type-checked, linted,
  i18n-checked and statically built; it was not driven in a browser with a live
  backend. The appended UI is read-only plus existing task-control/cancel APIs.
- **No real-world pentest.** No claim is made that any chain improves
  real-target results; only deterministic decision behaviour is verified.

## 6. Known unrelated limitation

`agent.TestOpenScanOutputConfinement` fails on this Windows host because
creating a symlink requires SeCreateSymbolicLinkPrivilege. This failure exists
independently of the autonomous-tool work and does not touch the planning
engine or the advanced-tool path.
