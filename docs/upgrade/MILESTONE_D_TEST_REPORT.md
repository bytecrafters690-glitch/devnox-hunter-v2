# DEVNOX HUNTER — Milestone D Test Report

Date: 2026-11-22
Host: Windows 11, Git Bash, Go toolchain as installed (`go version` below),
PostgreSQL 16 at `127.0.0.1:5432`, Node.js v24.22.1, no Docker, no gcc.

This report records every validation command that was actually executed for
Milestone D, its exact outcome, and what that outcome does and does not prove.
Nothing here is inferred from the Milestone C record; where a check could not be
run it says so.

---

## 1. Environment and method

| Item | Value |
| --- | --- |
| Module | `github.com/Autumn-27/artex` |
| Database for DB-backed tests | `ARTEX_PG_DSN=postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable` |
| Race detector | unavailable — `-race requires cgo`, no gcc on host |
| Docker | not installed; no container or volume command was run |
| Browser E2E | not performed (no live stack stood up) |

DB-backed tests skip themselves when `ARTEX_PG_DSN` is unset; all runs below
either set it explicitly or are documented as skip-by-design.

---

## 2. Mandated Go checks

| Command | Result | Evidence |
| --- | --- | --- |
| `go build ./...` | **PASS** (exit 0) | Ran after the final Milestone D code changes |
| `go vet ./...` | **PASS** (exit 0, no diagnostics) | Same tree as the build |

---

## 3. Package-level test results

Individual package runs (with `ARTEX_PG_DSN` set where the package requires it):

| Package | Result | Wall time |
| --- | --- | --- |
| `attackgraph` | ok | 1.216s |
| `verification` | ok (clean run) | 2.902s |
| `remediation` | ok | 1.205s |
| `detection` | ok | 1.256s |
| `strategy` | ok | 2.117s |
| `db` | ok (full suite, real PostgreSQL) | 228.221s |
| `server` (Milestone D APIs only) | ok — 4/4 | 5.821s |

The five pure-engine packages (`attackgraph`, `verification`, `remediation`,
`detection`, `strategy`) contain the Milestone D decision logic and its unit
tests. `db` covers migrations 0016–0020 and the persistence layer against a real
database, including the schema/checksum test.

### 3.1 Milestone D server API tests

`go test ./server -run 'TestMilestoneD' -v -count=1` with the PG DSN:

| Test | Result |
| --- | --- |
| `TestMilestoneDIntelligenceAndAttackPathAPI` | PASS |
| `TestMilestoneDVerificationAdaptersAPI` | PASS |
| `TestMilestoneDDetectionAPI` | PASS |
| `TestMilestoneDRemediationLifecycleAPI` | PASS |

These tests exercise the HTTP surface end to end against PostgreSQL: record
intelligence, enumerate adapters, evaluate detections, write remediation
transitions and the deliberate verify step, including the auth wrapper and JSON
shapes consumed by the frontend.

---

## 4. Full server package suite

The `server` package contains 138 test files and every pre-existing feature's
HTTP tests. Four full runs were made while narrowing this down:

| Run | Command | Result |
| --- | --- | --- |
| 1 | `go test ./...` (default 10m package timeout) | `FAIL server 608.597s` — the package hit the default timeout and dumped goroutines; `verification` separately failed `TestTimingConfirmed` |
| 2 | `go test ./server -timeout 30m` | `FAIL server 671.080s` — completed inside the extended timeout, so this was a test failure, not a timeout; names not captured |
| 3 | `go test ./server -timeout 30m -v` (no DSN) | `FAIL server 74.882s` — 2 failures (`TestExecPython`, `TestSkillRelPath`); all 270 DB-backed tests skipped because `ARTEX_PG_DSN` was unset |
| 4 | `ARTEX_PG_DSN=… go test ./server -timeout 30m -count=1 -v` | `FAIL server 673.538s` — 524 passed, **18 failed**, 17 skipped, all DB-backed tests executed |

### 4.1 Run 1 details

- `verification.TestTimingConfirmed` failed with
  `state=rejected (the test median (41ms) is not slower than the baseline
  median (70ms); the time-based injection did not reproduce.)`. The timing probe
  is host-load sensitive; the engine's own behaviour (marking the probe
  `rejected` rather than guessing) was correct. A later clean `verification`
  package run passed.
- The `server` failure was a **timeout panic** at the default 10-minute limit,
  with a goroutine dump showing idle enrichment workers. It was not a test
  assertion failure. That is why Run 2 was started with `-timeout 30m`.

### 4.2 Run 4 — the definitive failure list

The 18 top-level failures in Run 4 are the **same 18** already documented for
Milestone C (`MILESTONE_C_FINAL_TEST_REPORT.md` §3.2). They are host-environment
issues on this Windows machine, not Milestone D tests:

| Tests | Count | Root cause (observed) |
| --- | --- | --- |
| `TestCustomCommandRenderedTargetGated`, `TestGateOffTaskIsUnchanged` | 2 | Windows PowerShell 5.1 rejects `&&` as a statement separator |
| `TestExecPython`, `TestBypass_CustomScriptToolTargetNotGated` | 2 | Microsoft Store Python alias — `Python was not found … [exit: exit status 9009]` |
| `TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`, `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, `TestVerificationProofPOE3MissingQuoteUnverified`, `TestVerificationProofPOE3ExactQuoteVerified`, `TestVerificationShortQuoteUnverified`, `TestVerificationOldStyleCallUnverifiedWithoutError`, `TestVerificationUnreadableStoreNotAssessedReportSaved`, `TestVerificationRejectsOutOfRangePOE`, `TestFindingWorkflowAutoHintToPlannerAndSetting`, `TestFindingWorkflowReporterBindsBeforeWritingReport`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` | 12 | evidence-store `sync … Access is denied` on Windows, e.g. `422 {"error":"traffic a: sync C:\\…\\evidence\\blobs\\e3: Access is denied."}` (pre-existing F3 area, out of scope) |
| `TestSkillRelPath` | 1 | test expects POSIX separators; Windows returns `scripts\\run.py` |
| `TestSpawnedTaskInheritsGateFromCaller` | 1 | one subtest (`no_scope,_parent_ref_names_a_gated_task`) fails on this host; the other five subtests pass (pre-existing F1 area, out of scope) |

None of these touch `attackgraph`, `verification` (as a package), `remediation`,
`detection`, `strategy`, the Milestone D DB layer, or the four Milestone D HTTP
tests. The Milestone D API tests (§3.1) pass in the same tree, and no Milestone D
file appears in any failing test's stack. No failure was caused by migrations
0016–0020 or by the pure-engine packages, which pass independently (§3).

This is reported as a failure, not excused. It does mean `go test ./...` is not
green on this host; it also means Milestone D introduced no new server failure.

---

## 5. Race detector

**NOT RUN.** `go test -race` fails to build on this host:

```
-race requires cgo
```

Enabling cgo then fails with `cgo: C compiler "gcc" not found`. The intended
commands for a host that supports it:

```
go test -race ./attackgraph ./verification ./remediation ./detection ./strategy ./db -count=1
ARTEX_PG_DSN=… go test -race ./server -run 'TestMilestoneD' -count=1
```

This is a gap, not a pass.

---

## 6. Frontend checks

All run from `web/`.

| Check | Command | Result |
| --- | --- | --- |
| TypeScript | `npx tsc --noEmit` | **PASS** (exit 0) after the `DetectionTechniqueCoverage` fix |
| i18n parity | `npm run test:i18n` | **PASS** — `i18n: 3311 literal keys checked against 3384 tr.json entries` |
| Biome (changed files) | `npx biome check <changed files>` | **PASS** — 0 errors on changed files; repository-wide run retains pre-existing style warnings (nested ternaries, `useSortedClasses`) |
| Production build | `npx next build` | **PASS** — `/function/validation` and `/function/strategy` prerendered |

### 6.1 Frontend limitations

- **No browser E2E was performed.** The pages were type-checked and included in
  a successful production build; they were not driven in a browser against a
  live backend. Interactive behaviour (tabs, refresh/evaluate/verify buttons,
  optimistic state) is therefore verified only at the type/contract level.
- The repository-wide `npx biome check` is not clean; the pre-existing violations
  predate Milestone D. Only the changed files were brought to zero errors.

---

## 7. What this evidence supports — and what it does not

**Supported:**

- The code compiles, passes `go vet`, and the Milestone D decision engines and
  DB layer pass their own tests, including a full `db` suite against PostgreSQL.
- The four Milestone D HTTP tests pass against a real database.
- The frontend type-checks, its i18n table is complete for every literal key,
  and it builds for production.

**Not supported:**

- A claim that `go test ./...` is fully green. The `server` package has
  pre-existing, host-dependent failures; Milestone D did not clear them and does
  not hide them.
- Race freedom. The race detector was not run.
- Browser-level UI correctness. No E2E run.
- Any production-readiness claim. Tests were run against a local PostgreSQL and
  fixtures only; no lab network, live SIEM connector, or Docker deployment was
  exercised.
