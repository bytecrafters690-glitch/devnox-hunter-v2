# Milestone D.1 — Test Report

Executed 2026-11-22 on the development host. Every result below is from an
executed command; nothing is inferred from compilation or mocks.

Environment:

* Windows 11, Git Bash, Go 1.26.10 windows/amd64, Node 24.
* PostgreSQL `postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable`.
  Each test package suffixes its own database (`db` → `postgres_db`,
  `server` → `postgres_server`) and takes a shared PostgreSQL advisory lock
  (7337741002) for the whole package run, so PG test packages serialize.
* Frontend: Next.js 16.4.6 (Turbopack), React 19, biome, `@xyflow/react`.

---

## 1. Quality gates

| Gate | Command | Result | Status |
| --- | --- | --- | --- |
| Build | `go build ./...` | exit 0 | PASS |
| Vet | `go vet ./...` | exit 0 | PASS |
| D.1 pure engines | `go test ./attackgraph ./verification ./remediation ./detection ./strategy` | `ok` ×5, 124 tests PASS, 0 FAIL | PASS |
| DB package (PG) | `go test ./db/ -count=1 -timeout 45m` | `ok github.com/Autumn-27/artex/db 349.343s` | PASS |
| DB named D.1 + migration tests | targeted `-run` (see §4) | 18 PASS, `ok … 31.449s` | PASS |
| Server package (PG) | `go test ./server/ -count=1 -timeout 30m` | `FAIL … 1240.230s`, 18 failures | FAIL — all pre-existing (§2, §3) |
| Targeted D.1 server tests | 18 named tests (see §4) | 18 PASS, `ok … 29.266s` | PASS |
| 15-step E2E demo | `go test ./server/ -run '^TestMilestoneD1EndToEndDemo$'` | `--- PASS: TestMilestoneD1EndToEndDemo (2.02s)` | PASS |
| TypeScript | `npx tsc --noEmit` | exit 0 | PASS |
| i18n | `node scripts/check-i18n.mjs` | 3437 literal keys vs 3513 entries, exit 0 | PASS |
| Biome, D.1 files | `npx biome check <8 D.1 paths>` | 0 errors, 13 warnings, 42 infos, exit 0 | PASS |
| Biome, repo-wide | `npx biome check` | 201 errors, 236 warnings, 806 infos | pre-existing baseline (Milestone C: 201) |
| Production build | `npm run build` | exit 0 (Compiled 35.9 s; TS 35.3 s; 42 static pages) | PASS |
| Race detector | `go test -race …` | not run | NOT TESTED — host has no C compiler (`cgo: C compiler "gcc" not found`) |

The five engine packages passed individually and in the combined run:

```
ok  github.com/Autumn-27/artex/attackgraph   1.941s
ok  github.com/Autumn-27/artex/verification  8.961s
ok  github.com/Autumn-27/artex/remediation   3.878s
ok  github.com/Autumn-27/artex/detection     5.484s
ok  github.com/Autumn-27/artex/strategy      3.692s
```

## 2. Server suite: every failure is pre-existing

`go test ./server/ -count=1 -timeout 30m` ran to completion (1240.230 s, no
timeout panic) and reported 18 failing top-level tests. Each one is in a
category already documented before D.1 (`FINAL_AUDIT_HANDOVER.md`,
`MILESTONE_C_DEEP_AUDIT_REPORT.md`, `ARTEX_PHASE9_IMPLEMENTATION_REPORT.md`).
None exercises D.1 code, and no D.1 test failed.

**F3 — Windows evidence directory fsync (12 tests).** Cause is
`sync …\evidence\blobs\e3: Access is denied.` from `evidence/store.go:116`
(directory-handle fsync on Windows). F3 is pre-existing and out of scope; the
file was not modified.

| Test | Failure line |
| --- | --- |
| `TestFindingTrafficAPIAndExport` | `finding_traffic_test.go:154` — 422 on bind |
| `TestFindingTrafficArchiveV3RoundTripAndRetry` | `finding_traffic_test.go:264` |
| `TestFindingTrafficUTF8SegmentsAndInheritedWrites` | `finding_traffic_test.go:403` |
| `TestVerificationProofPOE3MissingQuoteUnverified` | `finding_verification_test.go:88` |
| `TestVerificationProofPOE3ExactQuoteVerified` | `finding_verification_test.go:100` |
| `TestVerificationShortQuoteUnverified` | `finding_verification_test.go:113` |
| `TestVerificationOldStyleCallUnverifiedWithoutError` | `finding_verification_test.go:126` |
| `TestVerificationUnreadableStoreNotAssessedReportSaved` | `finding_verification_test.go:138` |
| `TestVerificationRejectsOutOfRangePOE` | `finding_verification_test.go:154` |
| `TestFindingWorkflowAutoHintToPlannerAndSetting` | `finding_workflow_test.go:56` |
| `TestFindingWorkflowReporterBindsBeforeWritingReport` | `finding_workflow_test.go:299` |
| `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` | `traffic_rewrite_list_test.go:258` |

**F1 — spawned-task gate (1 test).** `TestSpawnedTaskInheritsGateFromCaller/no_scope,_parent_ref_names_a_gated_task`
fails with `spawned task gate = true, want false` (`target_gate_flag_test.go:293`).
This is the known F1 regression at `server/orchestration.go:316`; the file was
not modified and F1 is **not** claimed fixed.

**Windows tooling (5 tests).**

| Test | Host cause |
| --- | --- |
| `TestBypass_CustomScriptToolTargetNotGated` | no real Python on PATH (`exit status 9009`) |
| `TestExecPython` | same Python stub |
| `TestCustomCommandRenderedTargetGated` | PowerShell 5.1 rejects `&&` as a separator |
| `TestGateOffTaskIsUnchanged` | same PowerShell behavior |
| `TestSkillRelPath` | Windows `\` separators vs the test's POSIX `/` expectation |

## 3. Package-timeout history (recorded so it is not mistaken for test results)

* `go test ./server/` with the default 10-minute package timeout hit that
  timeout (~608 s) on this host; the dump showed idle workers and no failing
  assertion. The suite genuinely needs ~20 minutes here, so it was rerun with
  `-timeout 30m` and completed with the 18 failures above.
* An earlier `go test ./db/ -timeout 10m` timed out at 613 s because the
  server suite was holding the shared advisory lock; the db package was waiting
  inside `TestMain` (`db/testmain_test.go`), not failing. Run alone, the same
  suite finishes in 349 s (`ok`).
* Piped test commands return the pipe's exit code, so all suites were redirected
  to log files and the logs inspected directly.

## 4. D.1 test inventory

**Pure engines — 124 top-level tests, 0 failures:**

* `attackgraph/attackgraph_test.go`, `attackgraph/entities_test.go` — typed
  entities/relationships, stable IDs, states, hypotheses, bounded alternatives,
  no-edge-from-speculation, ranking by verified evidence.
* `verification/adapters_test.go`, `fixture_test.go`, `verification_test.go` —
  adapter safety gates, four levels, positive/negative fixture runner,
  outcome mapping, failed ≠ confirmed, cleanup on every outcome.
* `remediation/remediation_test.go`, `retest_test.go` — retest vocabulary,
  next-run scheduling, backoff, retry rules, dedupe keys.
* `detection/detection_test.go`, `detection/connectors_test.go` — scenario
  contract, Splunk/Elastic/Sentinel/Defender bounded authenticated queries,
  same-origin pagination, typed auth failures, missing telemetry ≠ failure,
  coverage basis.
* `strategy/context_test.go`, `strategy_test.go`, `executor_test.go` — context
  digest, recommendations without plan mutation, reassessment.

**Server (PG-backed) — targeted `-run`, 18 PASS in 29.266 s:**

```
TestTypedGraphAPI
TestMilestoneDDetectionAPI
TestDetectionConnectorCredentialsAreSealedAndWriteOnly
TestDetectionConnectorHealthAndQueryAPI
TestRetestAPIJobLifecycleAndSecretRedaction
TestRetestAPIValidation
TestRetestActiveStatusLifecycle
TestRetestValidationSeedingAndScope
TestRetestWorkerFailedAttemptRetriesWithBackoff
TestRetestWorkerFixedResolvesWithBeforeAndAfter
TestRetestWorkerRefusesUnapprovedIntrusivePlan
TestRetestWorkerStillVulnerableReopens
TestRetestWorkerWithoutBeforeIsInconclusive
TestRetestStopsFailuresAndNoVerdict
TestRetestFixedUpdatesFindingThroughConversation
TestRetestHTTPThroughConversationAndTools
TestStrategyCarriesContextRecommendationsWithoutTouchingThePlan
TestVerificationSelfTestProvesTheEngineOnLoopback
```

**DB (PG-backed) — named run, 18 PASS in 31.449 s:** fresh-database migration,
ordered/once-applied migrations, `RejectAbsentAttackPaths` history retention and
reactivation, retest dedupe/sealed plan, lease claim/reclaim/complete, manual
steering, conversation flag copy, and the fixed-triage rules.

**E2E:** `server/milestone_d1_e2e_test.go` — the 15-step demo described in
`MILESTONE_D1_E2E_DEMO_REPORT.md`; final rerun PASS in 2.02 s.

## 5. Frontend gates

* `npx tsc --noEmit` — exit 0 after the final edits.
* `node scripts/check-i18n.mjs` — 3437 keys checked, exit 0.
* Biome on the D.1 surfaces (typed graph explorer, attack-graph page,
  validation page, retests tab, retest dialog/panel, verification badge/history)
  initially reported **5 errors** — formatter and import-order diagnostics in
  `retests-tab.tsx`, `finding-retest-dialog.tsx`, `finding-retest-panel.tsx`.
  `biome check --write` fixed them mechanically (formatting/import order only,
  no behavior change); the rerun reports **0 errors** (13 lint warnings, 42
  nursery infos). The repo-wide count returned to the Milestone C baseline of
  201 pre-existing errors.
* `npm run build` — exit 0 after the fixes.
* Browser E2E — **not performed** (§6).

## 6. Not tested

| Item | Why |
| --- | --- |
| Live SIEM integration | No tenant credentials. Adapters are implemented and protocol-tested; every claim is marked "live integration unverified". |
| Browser E2E | No live stack was stood up; doing so would create persistent users/sessions in the shared dev database, which the preservation constraints forbid deleting. UI evidence is type checking, i18n, lint scope and the production build. |
| Docker / live lab | No Docker daemon on this host. |
| Race detector | No C compiler for cgo. |

## 7. Preservation statement

The three forbidden defects were not touched and are **not** claimed fixed:

* F1 `server/orchestration.go:316` — still fails as before.
* F2 `server/mcp_policy.go:227` — not part of these tests' scope; unchanged.
* F3 `evidence/store.go:116` — source of the 12 Windows failures above;
  unchanged.

No completion is claimed from compilation alone, and no failing test was
skipped, relabeled or hidden.

## 8. Reproduce

```bash
export ARTEX_PG_DSN='postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable'

go build ./...
go vet ./...
go test ./attackgraph ./verification ./remediation ./detection ./strategy -count=1 -v

go test ./db/ -count=1 -timeout 45m
go test ./server/ -count=1 -timeout 30m                 # 18 pre-existing failures
go test ./server/ -count=1 -timeout 5m -v -run '^TestMilestoneD1EndToEndDemo$'

cd web
npx tsc --noEmit
node scripts/check-i18n.mjs
npx biome check
npm run build
```
