# ARTEX — Remaining Test Debt & End-to-End Validation

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

Date: 2026-11-21
Repository: `github.com/Autumn-27/artex`
Host: Windows 11, Go 1.26.10 (`windows/amd64`, `CGO_ENABLED=0`), PostgreSQL 16.15
(local, via `ARTEX_PG_DSN`), Node 24.x. Docker is not installed, and no external
LLM provider was configured for the end-to-end run.

Scope and constraints: close the remaining test debt identified by the audit,
run end-to-end validation in a local authorized environment, and report exactly
what was and was not executed. **No new features.** **F1, F2 and F3 are deferred
findings and were not modified, refactored or worked around.** No schema,
migration, key-derivation or API change was made in this task; the only
non-test edits are two comment corrections.

---

## 1. Executive summary

- Eight test-debt items were repaired (plus one additional DB fixture defect that
  the PostgreSQL run exposed). All repairs are test-fixture or documentation
  changes; production behaviour is unchanged.
- Every targeted repaired test passes against a real PostgreSQL 16.15, and the
  whole `db` package passes (`ok db 255.186s`).
- `go test ./...` was executed with PostgreSQL. Every package passes except:
  `agent` (2 Windows environment failures), `evidence` (5 × F3), and `server`
  (18 ×: 12 F3, 5 Windows environment, 1 F1). No non-deferred defect remains.
- Local end-to-end API validation passed for startup, authentication,
  authorization, CORS, campaign creation, target-gate default, task outcome,
  report and tool registration.
- **NOT RUN:** the dashboard/UI (no embedded web build), every LLM-driven
  workflow and agent tool execution, evidence persistence on Windows (blocked by
  F3), and Linux/Docker/`-race` (environment unavailable).
- **Readiness: conditional NO-GO.** F1 and F3 must be fixed before a lab pilot;
  F2 before agent-created MCP servers are exposed; production additionally needs
  a Linux/Docker smoke test and a real LLM-driven campaign run.

---

## 2. Environment and method

| Item | Value |
| --- | --- |
| OS | Windows 11 (build 22621) |
| Go | 1.26.10, `windows/amd64`, `CGO_ENABLED=0` |
| Database | PostgreSQL 16.15 on `localhost:5432`; password from `%APPDATA%\postgresql\pgpass.conf`; test packages use `postgres_db` (and per-package suffixed databases) created by the harness |
| DSN used | `postgres://postgres@localhost:5432/postgres?sslmode=disable` in `ARTEX_PG_DSN` |
| Docker | absent — Docker build/compose could not be run |
| LLM | no provider configured (deliberate); server logs `no LLM provider configured — engine idle` |
| Targets | `localhost` only; no external system was contacted |

The test harness rewrites `ARTEX_PG_DSN` per package
(`db.SuffixTestDatabase`, e.g. `postgres_db`, `postgres_server`), so packages do
not contend on the same tables. The migration suite creates and drops its own
scratch databases.

---

## 3. Exact changes

No production code path was changed. All edits below are tests, test fixtures or
comments. F1 (`server/orchestration.go`), F2 (`server/mcp_policy.go`) and F3
(`evidence/store.go`) are untouched.

| # | File:line | Kind | Change |
| --- | --- | --- | --- |
| 1 | `db/migrate_test.go:141` | test expectation | Applied-migration list extended to `0009_finding_dedup.sql` and `0010_finding_verifications.sql` (versions 1–10). Per-file SHA-256 checksum verification preserved; the test still asserts version order and names. |
| 2 | `db/evidence_rewrite_flag_test.go:104` | test fixture | Pre-0008 database now receives only embedded migrations whose 4-digit prefix is `< "0008"`. Previously only the `0008_` prefix was skipped, so 0009/0010 were applied first and Open correctly refused the out-of-order replay. |
| 3 | `agent/finding_recorder_test.go:52` | test expectation | The three report calls now cover idempotent admission: first call `finding recorded:`, later calls `finding already recorded:` with `Deduplicated:true`, identical finding/node ids, one `findings` row, and unchanged evidence. |
| 4 | `agent/finding_reasoning_test.go:54` | test fixture | The two reasoning cases use distinct finding names, so they remain two independent findings (a shared identity is now deduplicated into one row). |
| 5 | `db/finding_dedup_test.go:107` | new test | `TestRecordFindingDedupBindsEvidence`: duplicate report with different prepared traffic returns the existing finding, adds a second binding, and leaves exactly one finding row. |
| 6 | `server/secrets_api_test.go:25` | test fixture | Fixture MCP server now has a valid operator URL (`http://127.0.0.1:9`). `validateMCPShape` still requires http/https; validation was not weakened. |
| 7 | `server/task_outcome_test.go:20` | test fixture | `New()` runs before `CreateTask`, so the task is never admitted to the engine and the outcome card's documented pre-admission `created` state is tested deterministically. |
| 8 | `depscan/scanner_test.go:170` | test fixture | Timeout test uses an already-expired deadline and a runner returning `context.DeadlineExceeded`. `classifyRun` timeout semantics are unchanged. |
| 9 | `db/attack_graph_test.go:23,29-32` | test fixture | Fixture domains are unique per run, and `d.Close` is a `t.Cleanup` registered before the row cleanup. Two defects: fixed domains collide with the global `uq_av2_root_domain` in the persistent test database, and `defer d.Close()` ran before `t.Cleanup`, so cleanup silently used a closed handle and leaked fixtures on every run. |
| 10 | `server/dto.go:66` | comment | `target_gate` comment now says "off unless explicitly enabled, editable mid-run" (was "on by default"). |
| 11 | `server/server.go:1713` | comment | API field comment now says "omitted/null = off, explicit true enables it" (was "on by default for new campaigns"). |
| 12 | `docs/upgrade/TEST_RESULTS.md` | docs | Superseding note plus §24 recording the PostgreSQL-backed outcomes and the deferred F1/F2/F3 status. |

The leaked `graph-…example.test` assets, credentials and tasks left in the local
test database by earlier failed runs of the attack-graph fixture (no remaining
references) were deleted after the repair.

---

## 4. TaskOutcomeCard investigation

Observed failure: the outcome endpoint reported `done` while the test expected
`created`.

Established lifecycle (source evidence):

- `tasks.status` defaults to `created`.
- `Server.New` restores runtimes: `restoreTaskRuntimes` loads existing tasks and
  calls `engine.Run` for every non-terminal task (`server/engine.go`,
  `restoreTaskRuntimes`).
- Once a `plannerLoop` round finds no open goal and no active intent, the
  goalless branch (`server/engine.go:964–981`) calls
  `SetTaskStatusGuarded(id, "done", "")`.
- Campaigns created through `POST /api/tasks` have a goal that is decomposed
  before `engine.Run`, so they are not goalless in practice.

Conclusion: `done` is the intended outcome for a goalless, intent-less task that
was admitted to the engine while an LLM is configured. The test was
environment-dependent: it created the task before `New()`, so the task was
admitted and settled. The fix is the fixture ordering (change 7); **no engine
implementation was changed.** `TestTaskOutcomeCard` passes
(`ok server 11.121s`).

---

## 5. Test results

### 5.1 Static checks

```
gofmt -l <every changed Go file>     → no output
go build ./...                       → PASS
go vet ./db ./agent ./server ./depscan → PASS
```

### 5.2 Targeted tests (run, passed)

```
ARTEX_PG_DSN=… go test ./db/ -run 'TestOpenRecordsEmbeddedMigrations|TestOpenMigratesFreshDatabase|
  TestOpenAdoptsExistingTablesWithoutSchemaMigrations|TestMigrationsApplyNewVersionOnceInOrder|
  TestMigrationsFailClosed|TestFailingMigrationRollsBackAndBlocksOpen|TestMigrationsRefuseOutOfOrderVersion|
  TestEvidenceRewriteFlagMigrationAndRoundTrip|TestRecordFindingDedupAdmission|
  TestRecordFindingDedupBindsEvidence|TestFindingDedupKey' -count=1 -v
→ 11 tests PASS, ok db 34.373s

ARTEX_PG_DSN=… go test ./agent/ -run 'TestReportFindingOptionalTrafficWithoutCapture|
  TestReportFindingStoresReasoningFields|TestReportFindingSchemaReasoningFieldsOptional' -count=1 -v
→ 3 tests PASS, ok agent 7.470s

ARTEX_PG_DSN=… go test ./server/ -run 'TestSecretsNeverReturnedInClear|TestTaskOutcomeCard' -count=1 -v
→ 2 tests PASS, ok server 11.121s

go test ./depscan/ -run TestScanTimeout -count=1 -v   → PASS
go test ./depscan/ -run TestScanTimeout -count=20     → ok depscan 2.938s (20 consecutive passes)

ARTEX_PG_DSN=… go test ./db/ -count=1                 → ok db 255.186s
ARTEX_PG_DSN=… go test ./db/ -run TestAttackGraphInputLoadsTaskFacts -count=1  (twice)
→ ok db 5.665s / ok db 5.247s, no fixture rows left behind
```

The migration tests prove: versions 1–10 recorded with names and per-file
SHA-256 checksums; fresh database applies all migrations; an existing pre-0008
schema upgrades by applying 0008–0010 in order; a migration applies exactly once;
checksum tampering, failures and out-of-order versions fail closed and roll back.

The finding tests prove: duplicate reports are admitted idempotently (`finding
recorded:` once, `finding already recorded:` afterwards), never insert a second
row, and still bind each report's traffic evidence to the existing finding.

### 5.3 Full suite (observed)

`ARTEX_PG_DSN=… go test ./... -count=1` (13:17–13:26). Package results:

```
ok   archivestore   ok   attackgraph    ok   cmd/artex      ok   config
ok   cvekb          ok   depscan        ok   egress         ok   guard
ok   httpseq        ok   intercept      ok   llmpool        ok   llmrec
ok   mcphttp        ok   notify         ok   remediation    ok   report
ok   secretscan     ok   sidequestion   ok   traffic        ok   traffic/rewrite
ok   verification
FAIL agent     (95.948s)
FAIL db        (380.952s) — one fixture failure, repaired; package re-run → ok 255.186s
FAIL evidence  (12.713s)
FAIL server    (381.043s)
```

Classification — every failure was read from the test log:

| Class | Count | Tests | Evidence |
| --- | --- | --- | --- |
| Windows environment: symlink privilege | 2 | `agent/TestOpenScanOutputConfinement`, `agent/TestIngestScanOutputPG` | `A required privilege is not held by the client` |
| **F3 (deferred): directory fsync** | 5 | `evidence/TestEvidenceBindingLifecycle`, `TestEvidenceAtomicFailuresAndLegacy`, `TestEvidenceConcurrentBindAndDelete`, `TestEvidenceGCGraceAndActiveRestore`, `TestEvidenceBindingRewrittenExchange` | `sync …\evidence\blobs\…: Access is denied.` |
| **F3 (deferred): directory fsync** | 12 | `server/TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`, `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, `TestVerificationProofPOE3MissingQuoteUnverified`, `TestVerificationProofPOE3ExactQuoteVerified`, `TestVerificationShortQuoteUnverified`, `TestVerificationOldStyleCallUnverifiedWithoutError`, `TestVerificationUnreadableStoreNotAssessedReportSaved`, `TestVerificationRejectsOutOfRangePOE`, `TestFindingWorkflowAutoHintToPlannerAndSetting`, `TestFindingWorkflowReporterBindsBeforeWritingReport`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` | `sync …: Access is denied.` |
| Windows environment: PowerShell 5.1 / python stub / path separators | 5 | `server/TestCustomCommandRenderedTargetGated`, `TestBypass_CustomScriptToolTargetNotGated`, `TestGateOffTaskIsUnchanged` (PowerShell rejects `&&` / Store python), `TestExecPython` (exit 9009), `TestSkillRelPath` (Windows `\` vs POSIX `/`) | parser/output messages |
| **F1 (deferred): spawn gate** | 1 | `server/TestSpawnedTaskInheritsGateFromCaller/no_scope,_parent_ref_names_a_gated_task` | `spawned task gate = true, want false` (`server/target_gate_flag_test.go:293`) |

The `db` failure in that run was `TestAttackGraphInputLoadsTaskFacts`
(`duplicate key value violates unique constraint "uq_av2_root_domain"`), a
fixture-leak defect repaired in change 9; the package re-run is green.

### 5.4 Skipped tests

With `ARTEX_PG_DSN` set, the PostgreSQL-gated suites that skipped in every
earlier no-database run now execute. Tests previously recorded as SKIP and now
run and pass include:

- `db`: `TestRecordFindingDedupAdmission`, `TestRecordFindingDedupBindsEvidence`,
  `TestLLMRecordBodiesSealedAtRest`, the archive round-trip tests,
  `TestAttackGraphInputLoadsTaskFacts`, `TestVerification*`.
- `server`: `TestCreateTaskAcceptsTargetGate`, `TestTargetGateLiveSwitch`,
  `TestEvidence*`, `TestFindingTraffic*`, `TestVerification*`,
  `TestFindingWorkflow*`, `TestTaskArchiveRestore…`, `TestSecretsNeverReturnedInClear`,
  `TestTaskOutcomeCard`.
- `agent`: `TestIngestScanOutputPG` (executed; fails only on the Windows symlink
  privilege, not skipped).

No PostgreSQL test skipped in this run: with `ARTEX_PG_DSN` set, all
`SkipPGUnavailable` paths were bypassed and the tests above executed.

A verbose full-suite run (`go test ./... -count=1 -v`) reported 31 skips, none
related to the repaired debt and none caused by a missing database:

| Reason | Count | Examples |
| --- | --- | --- |
| Windows symlink privilege (`A required privilege is not held by the client`) | 22 | `TestConfinedFileTools*` symlink cases, `TestWorkspace*SymlinkConfinement`, `TestSkill*SymlinkConfinement`, `TestTaskArchivePackageSkipsSymlink`, `TestOpenBbotOutputConfined`, `TestIngestBbotToolConfined`, ask-operator upload cases |
| Needs a root process / credentials | 2 | `TestConfinedFileToolsAsRoot`, `TestResolveExecPrivilegeAsRoot` |
| Unix-only permission/link semantics | 2 | `TestOpenRestrictsCAKey` ("unix permission bits"), `TestConfinedFileToolsRefuseHardLinks` ("link counts are unix-only") |
| Documented known issue #9, explicitly skipped | 3 | `TestCaptureApprovalLifecycle`, `TestGraphOverviewExpandsAssociatedCompanyScope`, `TestSideUsageRecordedOnceOnConsumerCancellation` |
| External configuration absent | 1 | `TestLiveContextReview` (`ARTEX_REVIEW_LIVE_CONFIG`) |
| Optional oracle not provided | 1 | `TestCVSSV4OracleExhaustive` (`CVSS_V4_ORACLE`) |

The same verbose run confirmed the repaired `db` package is green and that the
25 remaining failures are exactly the 2 symlink-permission `agent`, 5 F3
`evidence` and 18 `server` failures classified in 5.3.

### 5.5 Repaired flake

`depscan/TestScanTimeout` previously used a 5 ms deadline plus a 10 ms runner
sleep and occasionally observed an unexpired context on Windows timer
granularity. It now supplies an already-expired deadline and a runner that
returns `context.DeadlineExceeded`; the production runner still kills the process
at the deadline. Result: 20 consecutive passes; the timeout classification path
is unchanged.

---

## 6. Deferred findings — NOT fixed

The operator explicitly deferred these three items; none was modified in this
task.

### F1 — spawn target gate regression (Medium, functional)

`server/orchestration.go:316` sets `gateState := true` for a spawned task whose
caller has no target scope, while API task creation defaults the gate to off
(`targetGateDefault`, `server/server.go:1727`). Observed in this run:

```
--- FAIL: TestSpawnedTaskInheritsGateFromCaller/no_scope,_parent_ref_names_a_gated_task
    target_gate_flag_test.go:293: spawned task gate = true, want false
```

Impact: spawned tasks can be gated when the operator asked for the default-off
behaviour. This test stays red by design until F1 is fixed.

### F2 — MCP dial-time private-address allowance (Medium, SSRF-to-private)

`server/mcp_policy.go` validates agent-created MCP servers as public-only at save
time (`validateMCPForAgent`), but the dial guard uses
`mcpAddrBlocked(a, true)`, which permits loopback/RFC1918 addresses at dial time.
A hostname that resolves publicly at save time and privately at dial time (DNS
rebinding) can therefore reach internal addresses. Metadata/link-local addresses
remain blocked. No code change and no new runtime test in this run; existing MCP
policy tests pass. Deferred.

### F3 — Windows evidence directory fsync (High on Windows only)

`evidence/store.go:116` calls `Sync()` on a directory handle opened with
`os.Open(dir)`; on this Windows host that returns `Access is denied`, so every
evidence bind fails with HTTP 422. Observed in 17 tests (5 `evidence`, 12
`server`) with `sync …: Access is denied.`, and reproduced standalone via
`go test ./evidence/ -run TestEvidenceBindingLifecycle`. Not modified.

---

## 7. End-to-end validation (local, authorized, isolated)

Setup: server binary built from this tree; dedicated scratch database; scratch
data/evidence/report directories; port 8799; `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN` and `OPENAI_API_KEY` unset so no external LLM call could
occur. Only local endpoints were used.

### 7.1 Verified (executed)

| Step | Result |
| --- | --- |
| `GET /api/health` | 200 |
| `GET /api/ready` | 200 |
| `GET /api/auth/status` before setup | 200, uninitialised |
| `POST /api/auth/init` with the setup token printed at startup | 200 |
| `POST /api/auth/login` with the initialised password | 200 + JWT |
| `GET /api/tasks` without a token | 401 |
| `POST /api/auth/login` with a wrong password | 401 |
| Cross-origin mutation | 403 |
| `POST /api/tasks` with a target-bearing goal (≥ 80 chars) | 201; response `target_gate: false` |
| `GET /api/tasks/{id}` | 200 |
| `GET /api/tasks/{id}/outcome` | 200, status `created` |
| `GET /api/report?task={id}` | 200 |
| `GET /api/tools` | 200; lists `attack_graph`, `cve_lookup`, `dependency_scan`, `fix_plan`, `http_sequence`, `secret_scan`, `verify_finding` |

This verifies startup, schema bootstrap, initialisation, authentication,
authorization, the CORS/CSRF guard, the target-gate default, campaign creation,
task read, outcome card, report endpoint and new-tool registration.

### 7.2 NOT RUN (not claimed as passed)

- **Dashboard UI and browser flows.** The binary built here has no embedded web
  assets (`GET /` → 404) and `web/` has no installed dependencies, so no UI flow
  was exercised.
- **Recon/planning workflow and agent tool execution** (`verify_finding`,
  `secret_scan`, `dependency_scan`, `attack_graph`, `fix_plan`,
  `http_sequence`) and **LLM-written report prose**. These require an LLM
  provider, deliberately not configured. The tool logic is covered by package
  tests (attackgraph, remediation, secretscan, depscan, verification, agent),
  not by an end-to-end run here.
- **Evidence persistence through the API.** Blocked on this host by F3
  (deferred); not exercised end to end.
- **Linux, Docker image/compose (`HEALTHCHECK`, startup) and `-race`.** Docker is
  absent and CGO is disabled; **NOT RUN**.

Cleanup verified: server process terminated, scratch database dropped, scratch
directories removed; no `artex%` database or `artex` process remained.

---

## 8. Remaining limitations and deployment readiness

| Area | State |
| --- | --- |
| Remaining test debt | Closed. All targeted tests pass; `db` package green under PostgreSQL. |
| F1 spawn gate | Open. One test red. Must be fixed before any deployment. |
| F3 Windows evidence | Open. 17 tests red on Windows. Fix, or declare Windows unsupported for evidence features. |
| F2 MCP dial allowance | Open and unmodified. Resolve before exposing agent-created MCP servers. |
| Windows environment failures | Symlink, PowerShell 5.1 and Microsoft Store python limitations of this host; not product defects. Linux behaviour not verified here. |
| End-to-end | API/auth/scoping paths verified locally; UI and LLM-driven loop NOT RUN. |
| Docker/Linux | NOT RUN. |

**Readiness verdict: conditional NO-GO.**

- **Lab pilot on Linux:** defensible after F1 is fixed and F3 is fixed (or
  Windows is declared out of scope for evidence), with a Docker/Linux smoke test
  (build, migrations, one campaign against a local target, evidence bind,
  report).
- **Production:** additionally requires F2 resolution, a real LLM-driven
  end-to-end campaign, UI validation, and `-race`/Linux CI evidence.

The test debt from the audit is closed; the three deferred findings are the
remaining blockers and are unchanged by this task.
