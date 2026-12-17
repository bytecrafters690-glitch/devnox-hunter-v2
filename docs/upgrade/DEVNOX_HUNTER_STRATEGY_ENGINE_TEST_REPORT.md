# DEVNOX HUNTER — Autonomous Security Reasoning & Strategy Engine

## Test Report

Date: 2026-11-21
Host: Windows 11, Go 1.26.10, Node 24, PostgreSQL 16 at `127.0.0.1:5432`
Database: dedicated test databases created per package by `db.SuffixTestDatabase`
Test DSN used: `ARTEX_PG_DSN=postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable`

All results below are from actual local runs, not projections.

---

## 1. Backend build and static analysis

| Command | Result |
| --- | --- |
| `go build ./...` | exit 0 |
| `go vet ./...` | exit 0 |

---

## 2. Milestone-B tests (all passing)

### 2.1 Pure engine — `go test ./strategy -count=1 -v`

```
--- PASS: TestDifferentArchitecturesDifferentStrategies
--- PASS: TestMissingIntelligenceCreatesInvestigation
--- PASS: TestNewEvidenceChangesStrategy
--- PASS: TestContradictoryEvidenceUpdatesConfidence
--- PASS: TestConfirmedFindingsChangePriorities
--- PASS: TestDuplicateExecutionPrevented
--- PASS: TestFailedOperationTriggersAlternative
--- PASS: TestBudgetAndDepthLimits
--- PASS: TestOperatorOnlyNeverAutonomous
--- PASS: TestPauseResumeCancel
--- PASS: TestInvalidEnrichmentRejected
--- PASS: TestDecisionCycleTerminates
--- PASS: TestTimeLimitStops
PASS
ok  github.com/Autumn-27/artex/strategy  0.067s
```

### 2.2 Server adapter and API — `go test ./server -run 'TestTaskStrategy|TestStrategy|TestAdvancedToolSchemaAdvertisesStrategyActions' -count=1 -v`

```
--- PASS: TestTaskStrategyEndpointsReadOnly
--- PASS: TestStrategyVersioningAndSharedState
--- PASS: TestStrategyControlLifecycle
--- PASS: TestStrategyKeepsOperatorOnlyToolsOutOfExecution
--- PASS: TestStrategyReassessesAfterCompletedRun
--- PASS: TestStrategyNextNeverDispatches
--- PASS: TestAdvancedToolSchemaAdvertisesStrategyActions
PASS
ok  github.com/Autumn-27/artex/server  5.905s
```

These tests run against real PostgreSQL tasks, assets and findings. `TestStrategyReassessesAfterCompletedRun` persists a real HTTP asset with a `jwt` technology, generates a strategy that selects `jwt_tool/decode`, executes that operation through the normal `RunAdvancedTool` path, then asserts a second version exists with a non-empty reason and that the new plan skips the completed operation.

### 2.3 Persistence — `go test ./db -run 'TestStrategy|TestMigrations' -count=1 -v`

```
--- PASS: TestMigrationsApplyNewVersionOnceInOrder
--- PASS: TestMigrationsFailClosed
--- PASS: TestMigrationsRefuseOutOfOrderVersion
--- PASS: TestStrategyVersionsAppendOnly
--- PASS: TestStrategyStatusTransitionsAndDecisions
--- PASS: TestStrategyRowsCascadeWithTask
PASS
ok  github.com/Autumn-27/artex/db  12.224s
```

### 2.4 Agent surface — `go test ./agent -run 'TestAdvancedToolStrategy' -count=1 -v`

```
--- PASS: TestAdvancedToolStrategyActionsSharedByPlannerAndWorker
--- PASS: TestAdvancedToolStrategyNeedsTask
--- PASS: TestAdvancedToolStrategyUnavailableWithoutEngine
PASS
ok  github.com/Autumn-27/artex/agent  0.192s
```

---

## 3. Fifteen required scenarios → test mapping

| # | Required scenario | Test(s) | What is asserted |
| --- | --- | --- | --- |
| 1 | Different architectures produce different strategies | `TestDifferentArchitecturesDifferentStrategies` | A web/JWT profile and an IP/service profile select different phases, objectives and operations |
| 2 | Missing intelligence creates investigation objective | `TestMissingIntelligenceCreatesInvestigation` | Empty profile yields target-surface investigation objective, not an intrusive plan |
| 3 | New evidence changes the strategy | `TestNewEvidenceChangesStrategy`, `TestStrategyVersioningAndSharedState`, `TestStrategyReassessesAfterCompletedRun` | Digest change writes v+1 with `supersedes` and a reason; unchanged evidence does not bump |
| 4 | Contradictory evidence updates confidence | `TestContradictoryEvidenceUpdatesConfidence` | Contradiction wins, confidence drops to 0.15, value retained |
| 5 | Confirmed findings change priorities | `TestConfirmedFindingsChangePriorities` | Verified/evidence-backed findings outrank unverified ones; theoretical label differs |
| 6 | Duplicate operations avoided | `TestDuplicateExecutionPrevented` | Completed/running/rejected operations are not selected again; prior version's operation is skipped after execution |
| 7 | Failed operation triggers an alternative | `TestFailedOperationTriggersAlternative` | Exhausted retry moves selection to the next candidate |
| 8 | Budget and depth limits enforced | `TestBudgetAndDepthLimits` | Budget/depth exhaustion stops selection with a reason |
| 9 | Target Gate blocks unapproved targets | Existing `TestAdvancedRunTargetGateBlocksUnapprovedHost` (unchanged, passing) | Dispatch through admission is still denied for an unapproved host; strategy tests assert no run is ever created |
| 10 | Hydra never autonomously dispatched | `TestOperatorOnlyNeverAutonomous`, `TestStrategyKeepsOperatorOnlyToolsOutOfExecution`, agent `TestAdvancedAgentInterfaceRefusesOperatorOnly` | Hydra appears only as an approval request; approving it records a decision and produces zero hydra runs; validation rejects it in plans |
| 11 | History is auditable | `TestStrategyVersionsAppendOnly`, `TestStrategyVersioningAndSharedState`, `TestStrategyStatusTransitionsAndDecisions` | Append-only rows, duplicate version rejected, newest-first history, decisions carry kind/reason/actor/detail |
| 12 | Pause / resume / cancel | `TestPauseResumeCancel`, `TestStrategyControlLifecycle` | Transitions persist, invalid transitions return 400, decisions read `paused`/`stop` accordingly |
| 13 | Planner and worker share state | `TestAdvancedToolStrategyActionsSharedByPlannerAndWorker`, `TestStrategyVersioningAndSharedState` | Two tool sets over the same task return the same digest/payload; agent view matches the dashboard view |
| 14 | Invalid/fabricated LLM decisions rejected | `TestInvalidEnrichmentRejected` | Exploitation claims, hydra, unknown operations, nonexistent findings, unknown objective ids and ungrounded areas reject the whole enrichment; deterministic strategy stands |
| 15 | Termination at stop conditions | `TestDecisionCycleTerminates`, `TestTimeLimitStops`, `TestBudgetAndDepthLimits` | Repeated decisions eventually return `stop`; time limit and hard limits stop selection |

Additional coverage: read-only endpoints create no tool runs; `strategy_next` never dispatches across repeated calls; the stored `advanced_tool` schema advertises the four strategy actions.

---

## 4. Full repository suite

Command:

```
ARTEX_PG_DSN=... go test ./...
```

Result: **26 failing tests**, all in pre-existing packages and all attributable to the Windows host or deferred issues. Packages owned by this milestone are green:

```
ok  github.com/Autumn-27/artex/strategy   1.145s
ok  github.com/Autumn-27/artex/db         254.173s
ok  github.com/Autumn-27/artex/advtool    (cached)
```

Failures, grouped by environment cause:

| Cause | Tests |
| --- | --- |
| Windows symlink privilege (`A required privilege is not held by the client`) | `agent/TestOpenScanOutputConfinement`, `agent/TestIngestScanOutputPG` |
| Directory fsync denied on Windows (deferred F3) | `evidence/TestEvidenceBindingLifecycle`, `TestEvidenceAtomicFailuresAndLegacy`, `TestEvidenceConcurrentBindAndDelete`, `TestEvidenceGCGraceAndActiveRestore`, `TestEvidenceBindingRewrittenExchange`; `server/TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`, `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, `TestVerificationProofPOE3MissingQuoteUnverified`, `TestVerificationProofPOE3ExactQuoteVerified`, `TestVerificationShortQuoteUnverified`, `TestVerificationOldStyleCallUnverifiedWithoutError`, `TestVerificationUnreadableStoreNotAssessedReportSaved`, `TestVerificationRejectsOutOfRangePOE`, `TestFindingWorkflowAutoHintToPlannerAndSetting`, `TestFindingWorkflowReporterBindsBeforeWritingReport`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` |
| PowerShell does not accept `&&` as a separator | `server/TestCustomCommandRenderedTargetGated`, `TestGateOffTaskIsUnchanged` |
| Python not installed on host | `server/TestBypass_CustomScriptToolTargetNotGated`, `TestExecPython` |
| Windows path separators | `server/TestSkillRelPath` |
| Deferred F1 spawned-task gate regression | `server/TestSpawnedTaskInheritsGateFromCaller` |

None of these tests exercise the strategy package, the strategy endpoints or the strategy UI. They failed before this milestone on the same host and were intentionally not modified (F1/F2/F3 preservation rule).

---

## 5. Frontend validation

| Command | Result |
| --- | --- |
| `npx tsc --noEmit` | clean (no output) |
| `npm run test:i18n` | `i18n: 3111 literal keys checked against 3175 tr.json entries` |
| `npx biome check` on the changed files | 0 errors; 38 warnings + 4 infos (style-level: `useSortedClasses`, `noNestedTernary`, `noUnnecessaryConditions`, `noArrayIndexKey`, pre-existing `noExplicitAny`) |
| `NEXT_EXPORT=1 npx next build` | exit 0; `/function/strategy` listed as static, prerendered |
| `npm run test:polling` | `fail 0` |
| `npm run test:replay` | `fail 0` |
| `npm run test:upload` | `fail 0` |

Initial lint found two errors, both fixed and re-verified:

1. `useExhaustiveDependencies` — the task-loading effect referenced `scope` with an empty dependency list; rewritten to use the functional `setScope` updater.
2. Format drift — resolved with `biome format --write`.

---

## 6. Not tested (honest scope)

- Browser interaction with the dashboard (no browser session was run).
- A live model reply for enrichment (authorization/timeouts/validation were unit-tested with crafted JSON).
- Docker builds and containerized migration execution.
- Real tool execution against a real target (hydra, masscan, nuclei, kiterunner, adversary tools were not run).
- Long-running campaigns and the asynchronous post-run reassessment triggered by a real tool lifecycle.

---

## 7. Reproduction

```bash
# backend
go build ./... && go vet ./...
export ARTEX_PG_DSN="postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable"
go test ./strategy -count=1 -v
go test ./server -count=1 -run 'TestTaskStrategy|TestStrategy|TestAdvancedToolSchemaAdvertisesStrategyActions' -v
go test ./db -count=1 -run 'TestStrategy|TestMigrations' -v
go test ./agent -count=1 -run 'TestAdvancedToolStrategy' -v

# frontend
cd web
npx tsc --noEmit
npm run test:i18n
NEXT_EXPORT=1 npx next build
```
