# DEVNOX HUNTER — Milestone C Final Test Report

**Date:** 2026-11-22
**Host:** Windows 11 `10.0.22621` · Go `go1.26.10 windows/amd64` · Node `v24.18.0` · PostgreSQL 16.15 at `127.0.0.1:5432`
**Test database:** `ARTEX_PG_DSN=postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable` (packages derive `postgres_db` / `postgres_server`; no existing data removed)

This report records the commands actually executed and their actual outcomes. Nothing is claimed from compilation alone, and no browser or Docker verification is claimed because neither was performed.

---

## 1. Mandated Go checks

| # | Command | Result | Detail |
| --- | --- | --- | --- |
| 1 | `go build ./...` | **PASS** | exit 0, no output |
| 2 | `go vet ./...` | **PASS** | exit 0, no output |
| 3 | `go test ./strategy ./advtool -count=1` | **PASS** | `ok strategy 1.854s`, `ok advtool 3.261s` |
| 4 | `go test ./db -count=1 -timeout 900s` | **PASS** | `ok db 229.541s` (run before the test-only harness edits; `db/` unchanged since) |
| 5 | `go test ./server -run TestExecution -count=1 -timeout 900s` | **PASS** | 27/27 top-level tests passed (see §2) |
| 6 | Full `go test ./server -count=1` | **PARTIAL** | 520 passed, 18 failed, 17 skipped; every failure is a documented host limitation (§3) |
| 7 | `go test -race …` | **NOT TESTED** | `go: -race requires cgo`; host has no C compiler |

---

## 2. Execution group — 27/27 pass

Command (normally `go test ./server -run TestExecution`; see §3.1 for why the final run used a stripped, directly executed binary):

```
ARTEX_PG_DSN=… go test ./server -run TestExecution -count=1 -timeout 900s -v
```

First run: all 27 top-level tests passed in 155.4 s (before the antivirus incident below).

Final run (inside the full suite, fixed harness): **all 27 pass, 0 fail, 0 skip**:

| Test | What it proves |
| --- | --- |
| `TestExecutionAPIRequiresAuthentication` | every route is behind auth |
| `TestExecutionAPIStartControlAndScoping` | start/pause/resume/cancel/approve/limits over real HTTP; cross-task 404; duplicate start 409 |
| `TestExecutionAgentSupervisedSurface` | agent can start supervised only; control surface |
| `TestExecutionAgentCannotResumeAutonomousCampaign` | **new** — agent resume of autonomy refused |
| `TestExecutionAdmissionDeduplicatesEquivalentRuns` | no duplicate dispatch |
| `TestExecutionApprovalDiscardedWhenTransitionLosesRace` | **new** — no stale approval survives |
| `TestExecutionAutonomousDispatchesThroughAdmission` | autonomous dispatch through admission + runner |
| `TestExecutionCampaignStartControlLifecycle` | full lifecycle over HTTP |
| `TestExecutionCampaignViewReportsLimitsAndUsage` | status view reflects persisted limits/usage |
| `TestExecutionConcurrentStartsCreateOneCampaign` | one live campaign per task |
| `TestExecutionDurationLimitStopsCampaign` | wall-clock stop → `budget_exhausted`; terminal event present immediately |
| `TestExecutionEventHistoryIsConsistent` | event stream invariants |
| `TestExecutionLimitBoundariesStopDispatch` | 7 boundary subtests, zero runs at each boundary |
| `TestExecutionNeverDispatchesOperatorOnlyOperation` | hydra/operator-only never dispatched |
| `TestExecutionOperationTimeoutRecordsFailure` | real runner timeout → failed run, failure counter |
| `TestExecutionPausesOnOutOfScopeTarget` | scope refusal before dispatch |
| `TestExecutionPausesOnUnavailableTool` | unavailable tool pauses |
| `TestExecutionPausesUntilTargetGateApproves` | gate pause/resume |
| `TestExecutionPausesWhenSelectedToolIsDisabled` | disabled tool pauses |
| `TestExecutionRecoveryNeverRedispatchesInterruptedRun` | recovery never redispatches |
| `TestExecutionRecoveryParksInterruptedCampaign` | interrupted campaign parked |
| `TestExecutionRecoveryParksReadyCampaign` | **new** — `ready` campaign parked |
| `TestExecutionRefusesMasscanWithoutPrivilege` | no auto-elevation |
| `TestExecutionRequiresDatabaseHelper` | test harness guard |
| `TestExecutionSeclistsListCampaignAndOrdinaryPaths` | **new** — `seclists/list` genuine on both paths |
| `TestExecutionSupervisedApprovalGatesDispatch` | approval gate + rejection re-decides |
| `TestExecutionUsageMatchesCompletionEvents` | **new** — counters equal completion events |

---

## 3. Full server suite

Final run of the complete `./server` package (all tests, real DB):

| Metric | Value |
| --- | --- |
| Passed | **520** |
| Failed | **18** |
| Skipped | **17** |
| Wall time | ≈14 minutes |
| Execution-group failures | **0** |

### 3.1 Antivirus incident and the final run method

At 01:41–01:42 Windows Defender flagged the freshly built `server.test.exe` and a harness copy named `testssl.sh` as `Potentially unwanted software` (ThreatID 2147735503), then blocked new test binaries at exec and read. The cause was the test harness copying the ~40 MB test binary onto PATH as fake tools — a self-replication pattern.

This is an environment problem, not a product defect. The harness was changed (test code only; see the hardening report H8) to compile a tiny dedicated stub instead. Because the hostile-on-access scanner also flagged the fresh `server.test.exe` itself, the final full suite was compiled once with debug symbols stripped and executed directly from the package directory:

```
go test ./server -c -ldflags "-s -w" -o /tmp/server_smoke2.test.exe
ARTEX_PG_DSN=… /tmp/server_smoke2.test.exe -test.timeout 1800s -test.count=1
```

The executed code — test logic, product code, database — is identical; only the binary's debug symbols were stripped. This is stated so the evidence is not overstated.

### 3.2 The 18 failures — all host-environment, none Milestone C

| Tests | Count | Root cause |
| --- | --- | --- |
| `TestCustomCommandRenderedTargetGated`, `TestGateOffTaskIsUnchanged` | 2 | Windows PowerShell 5.1 rejects `&&` as a statement separator |
| `TestExecPython`, `TestBypass_CustomScriptToolTargetNotGated` | 2 | Microsoft Store Python alias: `Python was not found … exit status 9009` |
| `TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`, `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, six `TestVerification*`, `TestFindingWorkflowAutoHintToPlannerAndSetting`, `TestFindingWorkflowReporterBindsBeforeWritingReport`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` | 12 | evidence-store `sync … Access is denied` on Windows (F3, out of scope) |
| `TestSkillRelPath` | 1 | test expects POSIX separators; Windows returns `scripts\\run.py` |
| `TestSpawnedTaskInheritsGateFromCaller` | 1 | F1 spawned-task gate inheritance on this host (out of scope) |

None of these touch `strategy/`, `db/execution.go`, `server/execution*.go` or the advanced-tool runner.

### 3.3 Skips

17 skips, all expected on this host:

- symlink-confinement tests (workspace/skill/archive/ask-operator) — Windows refuses symlink creation without elevation;
- root-only executor tests (`TestResolveExecPrivilegeAsRoot`, …);
- live-context review.

---

## 4. Race detector

**NOT TESTED.** `CGO_ENABLED=0` on this host and no gcc; `go test -race` fails to build with `-race requires cgo`. A Linux or Docker runner should execute:

```
go test -race ./strategy ./advtool ./db -count=1
ARTEX_PG_DSN=… go test -race ./server -run TestExecution -count=1
```

---

## 5. Frontend / API verification

| Check | Command | Result |
| --- | --- | --- |
| TypeScript | `npx tsc --noEmit` | **PASS** (exit 0) |
| i18n | `node scripts/check-i18n.mjs` | **PASS** — 3202 literal keys vs 3275 `tr.json` entries |
| Biome (repo) | `npx biome check` | **PARTIAL** — 201 errors / 224 warnings pre-existing across 171 files (nursery `useSortedClasses`, nested ternaries); baseline, not introduced here |
| Biome (Milestone C panel) | `npx biome check src/components/execution-campaign-panel.tsx` | **PASS** — 0 errors (1 warning, 2 infos) |
| Next static build | `NEXT_EXPORT=1 npx next build` | **PASS** — exit 0, all routes exported |
| Frontend script tests | `node --test scripts/polling.test.mjs scripts/replay.test.mjs scripts/upload.test.mjs` | **PASS** — 18/18 |

### Browser E2E

**NOT TESTED.** No embedded UI build (`-tags embedui` + `server/webui/dist`) and no provisioned live stack were stood up in this audit. The execution panel is type-checked and participates in a successful static build, but that is not browser verification and is not claimed as such.

---

## 6. Docker

**NOT TESTED.** `docker` is not installed on the host. No container, compose, volume or database reset command was run at any point.

---

## 7. What this evidence supports — and what it does not

Supported by executed tests:

- the campaign loop uses the same admission and runner as every other path;
- `seclists/list` and `jwt_tool/decode` dispatch in-process with real run rows, events and checkpoints;
- usage/terminal state and their events are atomic;
- the ten-limit table is enforced (nine limits; `max_parallel` is deliberately not a scheduler);
- authorization boundaries hold, including the newly closed agent-resume-of-autonomy gap;
- restart recovery parks campaigns and never redispatches.

Not supported / not claimed:

- race-free operation (race detector unavailable);
- behaviour inside the container image (no Docker);
- browser behaviour of the dashboard;
- production readiness in general — this audit verifies Milestone C's chain and boundaries, not the whole product.
