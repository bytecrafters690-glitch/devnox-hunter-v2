# ARTEX Phase 9 — Operational API & Dashboard Execution

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

Implementation report for turning the ARTEX Intelligence dashboard from a
read-only surface into a controlled operational interface for the existing
engine. All work stayed inside the existing repository and reused the existing
tools, orchestration, persistence and security controls. No second verification
engine, scanner, sequencer or job framework was introduced.

Companion document: [`ARTEX_PHASE9_API_REFERENCE.md`](./ARTEX_PHASE9_API_REFERENCE.md).

> Deferred audit findings F1 (spawned-task target-gate regression), F2 (MCP
> private-address / DNS-rebinding) and F3 (Windows evidence directory fsync)
> were **not modified** in this phase — see §14.

---

## 1. Architecture inspected before writing code

- HTTP surface: `server/server.go` (`New`, `Handler`, route table, `requireAuth`,
  `s.approver(r)`, `writeJSON`/`writeErr`), `server/manager.go` (`Task`,
  `taskFromPG`, `targetScope`, `SequenceCapture`, run dirs), existing task and
  findings handlers.
- Agent tools reused unchanged: `agent/verification_tool.go` (`verify_finding`),
  `agent/secret_scan_tool.go`, `agent/dependency_scan_tool.go`,
  `agent/http_sequence_tool.go`; tool wiring via `agent.NewToolSet` +
  `SetFindingRecorder` / `SetProxy` / `SetSequenceCapture` / `SetTaskID` /
  `SetAssetStore` / `SetWorkBase`.
- Packages: `verification/` (probes, policy, persistence), `secretscan/`,
  `depscan/`, `httpseq/` (`Validate`, `Render`, `Run`, `StepRun`,
  `DefaultLimits`).
- Security: `intercept` target gate (`WithTaskContext`, `WithTargetScope`,
  `GateRenderedURL`), `guard.TargetBlockMessage`, egress/proxy path used by
  tools, `db/secrets.go` sealed-column registry.
- Persistence: `db/schema.sql`, `db/migrations/*`, `db/db.go`
  (`SuffixTestDatabase`, `ensureDatabase`), `db/operation_jobs.go` (Phase 9),
  `db/http_sequences.go` (Phase 9).
- Dashboard: Next.js App Router pages under `web/src/app/(main)/function/`,
  shared `web/src/lib/api.ts` + `types.ts`, i18n literal-key checker
  `web/scripts/check-i18n.mjs`, Biome config.
- Previous UI documents read: `docs/upgrade/ARTEX_UI_INTEGRATION_MAP.md`,
  `docs/upgrade/ARTEX_UI_INTEGRATION_REPORT.md`,
  `docs/upgrade/FINAL_AUDIT_HANDOVER.md`.

## 2. Files modified / added

Backend

| File | Change |
| --- | --- |
| `db/migrations/0011_operation_jobs.sql` | new additive migration (job table + indexes) |
| `db/migrations/0012_http_sequences.sql` | new additive migration (saved sequences) |
| `db/schema.sql` | mirrored both tables for fresh installs |
| `db/operation_jobs.go` | job CRUD, lifecycle guards, dedup, restart sweep |
| `db/http_sequences.go` | sealed-spec CRUD, bounds, task scoping |
| `db/secrets.go` | registered `http_sequences.spec` as a sealed column |
| `server/operations.go` | job runner, job endpoints, verification and scan triggers, gate precheck, redaction/validation helpers |
| `server/http_sequences.go` | sequence CRUD/run endpoints, spec redaction, step sanitization |
| `server/server.go` | route registration, lazy runner, startup sweep of interrupted jobs |
| `db/phase9_operations_test.go` | new DB tests |
| `server/phase9_unit_test.go` | new pure unit tests |
| `server/phase9_api_test.go` | new HTTP API tests (scratch DB) |
| `db/migrate_test.go` | expectation updated for migrations 0011/0012 (test-only) |

Frontend

| File | Change |
| --- | --- |
| `web/src/components/operation-status.tsx` | new reusable job status card, badge, polling hook, result summary |
| `web/src/components/verification-history-panel.tsx` | "Verify finding" dialog + job card + history refresh |
| `web/src/components/intelligence-findings-view.tsx` | scan dialogs, start buttons, job card, list refresh |
| `web/src/app/(main)/function/http-sequences/page.tsx` | saved sequences, create/view/run/delete, run results |
| `web/src/lib/api.ts` | Phase 9 API methods |
| `web/src/lib/types.ts` | Phase 9 types |
| `web/src/i18n/locales/tr.json` | 81 new keys (now 2983 entries) |

`db/migrate_test.go` also gained 0011/0012 in its expected list; the migration
tests failed on the old hard-coded list (versions 1–10) and pass again. No
migration file was edited.

## 3. New API endpoints

All under the existing `requireAuth` middleware.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/tasks/{id}/findings/{finding_id}/verify` | dispatch `verify_finding` |
| POST | `/api/tasks/{id}/scans` | dispatch `secret_scan` / `dependency_scan` |
| GET | `/api/tasks/{id}/http-sequences` | list saved sequences (metadata) |
| POST | `/api/tasks/{id}/http-sequences` | save a sequence |
| GET | `/api/tasks/{id}/http-sequences/{seq}` | redacted sequence detail |
| DELETE | `/api/tasks/{id}/http-sequences/{seq}` | delete a saved sequence |
| POST | `/api/tasks/{id}/http-sequences/{seq}/run` | dispatch `http_sequence` |
| GET | `/api/tasks/{id}/operations` | task job history |
| GET | `/api/tasks/{id}/operations/{job}` | one job |
| POST | `/api/tasks/{id}/operations/{job}/cancel` | cancel queued/running job |

Contracts, examples and error codes: `ARTEX_PHASE9_API_REFERENCE.md`.

## 4. Database changes

Two additive tables (no existing table, column or migration touched):

- `operation_jobs` — task FK (`ON DELETE CASCADE`), kind/status check
  constraints, dedup key, progress, result ref, JSONB result, error,
  requester, timestamps. Partial unique index
  `(task_id, kind, dedup_key) WHERE status IN ('queued','running') AND dedup_key <> ''`
  makes duplicate dispatch impossible under concurrent clicks; completed jobs
  leave the index so an explicit retry works.
- `http_sequences` — task FK, name/description, sealed `spec` TEXT, `hosts`
  JSONB, `step_count`, creator, timestamps.

`http_sequences.spec` is encrypted at rest through the existing secret-column
registry (`colHTTPSeqSpec`). Run-time variables are never stored.

## 5. Security controls

Server-side only; the dashboard is never trusted.

- **Auth**: every route inside the existing JWT middleware.
- **Task ownership**: path task resolved from the manager; its store, id, gate,
  capture and work directory are the only ones used.
- **Finding relationship**: `finding.TaskID` must equal the path task; mismatch
  → `409`. A finding id belonging to another task cannot be verified through
  this task.
- **Target authorization**: concrete baseline/test/sequence URLs are checked
  by `gatePrecheck` before dispatch; the reused tools re-check every rendered
  URL and redirect through `intercept.GateRenderedURL`, the pinned dialer and
  the egress path. Templated URLs are deferred to run time, where the tool
  renders and gates each request and enforces absolute http(s).
- **Input validation**: 256 KiB body cap, `httpseq.Validate`, relative-path
  validation for scans (absolute paths, drive letters, `..`, NUL, overlong),
  lockfile count, name/description/spec caps, timeout ranges.
- **Duplicate dispatch**: DB partial unique index + `ON CONFLICT DO NOTHING`;
  duplicates return the existing job with `deduplicated:true`.
- **Timeouts**: 3 min verification, 15 min scan, 5 min sequence.
- **Cancellation**: SQL only cancels `queued`; a running job's context is
  cancelled and the runner records `cancelled`. Terminal writes are guarded by
  `status IN ('queued','running')`, so a late write cannot overwrite.
- **Restart honesty**: `FailInterruptedOperationJobs` marks orphaned
  queued/running rows failed at startup — no fake “running forever” state.
- **Redaction**: sealed specs; header **names only**; bodies by size; URL
  userinfo and sensitive query values masked (`token`, `key`, `session`,
  `password`, `code`, `sig`, …); verification baselines reuse only
  `Accept`, `Accept-Language`, `Content-Type`, `X-Requested-With` (never
  cookies/authorization); job results use explicit field allowlists; results
  are size-capped (128 KiB → `{"truncated":true}`).
- **Audit**: `requested_by` from the JWT subject, target, dedup key, created /
  started / completed timestamps, terminal status and short error.

## 6. Dashboard changes

One reusable execution surface (`operation-status.tsx`) used by all three areas:

- `OperationStatusBadge` (queued/running/completed/failed/cancelled/rejected),
- `useOperationJob` (1.5 s polling until a terminal state),
- `OperationJobCard` (job id, kind, status, timestamps, safe progress/error,
  result summary, Refresh, Cancel, task and finding/result links),
- `OperationResultSummary` (readable key/value rendering of the safe summary).

**Verification page** (`verification-history-panel.tsx`): "Verify finding"
opens a confirmation dialog (baseline/test method + URL, probe, vuln class,
parameter + location, marker, payload, intrusive/OOB approvals). Submitting
dispatches the operation, shows the job card, and refreshes the verification
history when the job reaches a terminal state. The button only appears once a
finding is selected; the backend decides authorization and availability.

**Secrets / Dependencies pages** (`intelligence-findings-view.tsx`): header
action "Start secret scan" / "Start dependency scan" opens a confirmation
dialog (task selector from `api.tasks()`, path defaulting to `.`, optional
lockfile list for dependencies, offline / download-DB checkboxes). Dispatch →
job card → the findings list reloads on completion. Secret evidence keeps its
existing allowlist rendering; raw values are never fetched or shown.

**HTTP sequences page**: a "Saved sequences" card (task selector, refresh,
New sequence) with per-row View / Run / Delete. Create dialog supports name,
description, timeout and up to 20 dynamic steps (method, URL, headers JSON,
body, extract JSON). View shows the redacted spec (header names, body size,
extracted names, masked URLs). Run takes variables JSON and an optional
timeout, warns when traffic capture is unavailable, and renders step-by-step
results with status, size, redacted preview, traffic id + copy + traffic link.
Run action refuses (and the API returns `409`) when capture is off.

## 7. Operation lifecycle

```
queued ──► running ──► completed
   │           ├────► failed        (tool error, timeout, bad output)
   │           └────► cancelled     (operator cancel, cooperative)
   └──────► cancelled               (cancelled before the runner starts)
   (job row created, then run refused by dispatch checks) ──► rejected
```

- The row is inserted before work begins; creation *is* the dispatch and the
  audit record.
- `rejected` exists for dispatch/target-policy refusals decided after the row
  exists; current dispatch checks refuse before insertion (`403`/`400`), so the
  runner does not normally produce it.
- Progress is a short free-text note only — no invented percentages.
- Partial sequence runs are `failed` with the completed steps preserved as
  evidence.

## 8. Backend test results

Environment: Windows 11, PostgreSQL 16.15 running locally, scratch database
`artex_phase9_test` (+ per-package suffixed databases created by
`db.SuffixTestDatabase`). No test ran against the operator's application
database.

| Suite | Result |
| --- | --- |
| `go build ./...` | PASS |
| `go vet ./server ./db ./httpseq ./agent` | PASS |
| `gofmt` on all new/modified Go files | PASS |
| `go test ./db/ -run 'TestOperationJob\|TestFailInterrupted\|TestHTTPSequence'` | PASS (5 tests) |
| `go test ./db/ -run 'TestOpenRecordsEmbeddedMigrations\|TestOpenMigratesFreshDatabase\|TestOpenAdoptsExistingTables'` | PASS |
| `go test ./db/` (full package) | PASS (216 s) |
| `go test ./server/ -run 'TestPhase9'` | PASS (4 tests) |
| `go test ./server/ -run 'TestValidRelativeScanPath\|TestRedactURL…\|TestSequenceHosts…\|TestCheckSequenceTargets…\|TestRedactSequenceSpec…\|TestSanitizeSequenceSteps…\|TestDecodeStoredSequence\|TestOperationJobViewShape'` | PASS (8 tests) |
| `go test ./httpseq/` | PASS |
| `go test ./server/` (full package) | **FAIL** — 18 failures, all outside Phase 9 (see §8.1); every Phase 9 test in that run passed |

Coverage:

- authorized dispatch (secret scan through the HTTP API → real tool → persisted
  job → `completed`),
- unauthenticated requests → `401`,
- unknown task / cross-task job → `404`, finding/task mismatch → `409`,
- out-of-scope/unsupported input → `400`/`403` (bad tool, `/etc`, `..`,
  `ftp://`, 51 lockfiles),
- target gate precheck refusal (`403`) and non-http step detection,
- duplicate dispatch returns the same job (DB-level test),
- job persistence, retry after terminal, late finish does not resurrect,
- interrupted-job sweep on restart,
- sequence sealing at rest, list never carries the spec, redacted detail,
- cross-task sequence get/run/delete → `404`,
- run refused with `409` when traffic capture is off,
- scan result and job JSON contain no plaintext secret or scanned file names,
- cancel of a terminal job is a no-op.

### 8.1 Full server package suite

`go test ./server/` with the scratch DSN: **FAIL — 18 of the package's existing
tests**, none related to Phase 9 (all Phase 9 tests passed in the same run).
The failures are environmental or belong to the deferred findings:

| Area | Tests | Cause |
| --- | --- | --- |
| F1 spawn gate (deferred) | `TestSpawnedTaskInheritsGateFromCaller` | known F1 regression: “spawned task gate = true, want false” — deliberately not modified |
| F3 evidence fsync (deferred) | `TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`, `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, 7 `TestVerification*`, 2 `TestFindingWorkflow*`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` | `sync ...\evidence\blobs\e3: Access is denied.` — the known Windows evidence-directory fsync issue, deliberately not modified |
| Windows shell environment | `TestCustomCommandRenderedTargetGated`, `TestBypass_CustomScriptToolTargetNotGated`, `TestGateOffTaskIsUnchanged` (`&&` is not a PowerShell separator), `TestExecPython` (Python alias not installed) | host tooling, not code |
| Windows path separators | `TestSkillRelPath` | expects `/`, receives `\` on this host |

These same tests are unrelated to the Phase 9 code paths and were not changed
in this phase. Nothing in the Phase 9 suites depends on them.

## 9. Frontend test results

| Check | Result |
| --- | --- |
| `npx tsc --noEmit` | PASS |
| `npm run test:i18n` | PASS — 2918 literal keys vs 2983 `tr.json` entries |
| `npm run build` | PASS — all app routes built, including `/function/verification`, `/function/secrets`, `/function/dependencies`, `/function/http-sequences` |
| Biome on the four touched components/pages | no errors (17 warnings: pre-existing `noNestedTernary`, deterministic `noArrayIndexKey`, `noUnnecessaryConditions`) |
| Biome on `src/lib/api.ts` / `src/lib/types.ts` | 3 errors, all pre-existing at `HEAD` (format + import order); verified by checking the `HEAD` copies. Phase 9 additions are formatter-clean. |

No browser walkthrough was performed in this session (see §11).

## 10. Authorized end-to-end results

- **Secret scan**: executed end-to-end through the API against a local scratch
  workspace seeded with a synthetic AWS-key-shaped string. The real
  `secret_scan` tool ran, the job persisted and reached `completed`, and neither
  the job nor its result contained the planted value or the scanned file name.
  This validates dispatch → tool → persistence → status → redaction without a
  live target.
- **Verification**: dispatches through the real API; cross-task and missing
  baseline paths verified. An actual verification run against a live authorized
  target was **not** executed — none was provided in this environment.
- **HTTP sequence**: save/list/detail/redaction/delete and the `409` capture
  refusal verified. A real multi-step run against a target was **not** executed
  (traffic capture off in the fixture; no target).
- **Dependency scan**: dispatch validation verified; online OSV scan **not**
  executed (requires network); offline path not exercised here.
- **Operation dependencies**: no live-target feature (planner, worker, attack
  graph, traffic, reporting) was executed in this phase's tests other than the
  fixtures the server suite itself creates and deletes.

## 11. Status summary

| Item | Status |
| --- | --- |
| Operational APIs (A–E) | PASS |
| Server-side scope/target/finding enforcement | PASS |
| Job lifecycle, dedup, restart sweep | PASS |
| Sensitive-data protection (sealed spec, redaction) | PASS |
| Dashboard controls (verify/scan/sequence + reusable status card) | PASS (build + type + i18n verified) |
| Backend tests / builds / vet | PASS for Phase 9 suites; full `server` package suite has 18 pre-existing/environmental failures (§8.1) |
| Frontend type check / i18n / production build | PASS |
| Browser UI walkthrough | NOT RUN |
| Live authorized target E2E (verify, sequence, dependency scan) | NOT RUN |
| Spec/contract documentation | PASS |

Nothing in the deferred F1/F2/F3 areas was touched.

## 12. Remaining limitations

1. **No per-user authorization model.** ARTEX has a single operator identity;
   any authenticated operator can operate on any task, exactly as the rest of
   the dashboard allows. Task scoping here means “this task's data only”, not
   multi-tenant ownership.
2. **Sequence runs require traffic capture.** By design a run that records no
   traffic cannot become evidence, so the API refuses with `409`.
3. **Cancellation is cooperative.** Tools stop at their next request boundary;
   a blocking syscall may delay the terminal write.
4. **Scan target is the workspace.** The existing scanners take a relative path
   inside the task run dir; there is no arbitrary URL/host parameter, and none
   was invented. Dependency scans reach the network only when the operator asks
   for OSV data (`download_offline_databases`) or online mode.
5. **In-process runner.** A hard process kill loses the goroutine; the next boot
   marks the job `failed` (“interrupted by a server restart”) rather than
   resuming it.
6. **No retention policy** for `operation_jobs` / `http_sequences` beyond task
   deletion cascade.
7. **URL redaction is key-pattern based.** A credential placed under an
   unusual query-parameter name not in the sensitive list would be displayed;
   header and body values are never displayed regardless.
8. **No browser E2E / live-target E2E** in this environment.

## 13. Risks discovered

- `db/migrate_test.go` hard-coded migration versions 1–10, so the Phase 9
  migrations broke it. Fixed by listing 0011/0012; the assertion still checks
  every embedded migration's name and SHA-256.
- The initial save-time sequence check rejected fully-templated URLs
  (`{{base}}/login`) even though its own comment said run-time gating would
  handle them. Aligned the code with the comment: unresolved templates are
  deferred, and the tool enforces rendering, absolute http(s) and the target
  gate per request.
- `api.ts` / `types.ts` already failed Biome at `HEAD` (format/import order).
  Left untouched to avoid unrelated churn; Phase 9 additions are clean.
- The full `server` suite still fails in the deferred F1 (spawn gate) and F3
  (Windows evidence fsync) areas plus Windows shell/path assumptions (§8.1).
  These are pre-existing and were intentionally not modified.
- Verification dispatch pre-checks the baseline URL, and the tool re-checks at
  run time; an operator who supplies a URL that only becomes authorized later
  must re-dispatch. This is intentional (fail closed).

## 14. Confirmation: F1, F2, F3 untouched

- **F1 — spawned task target-gate regression**: no file in the spawn/target-gate
  path was modified in this phase. Phase 9 only *reads* the task's existing
  scope (`Task.targetScope`) and uses the existing gate calls; it does not
  change gate defaults, spawn admission or scope computation.
- **F2 — MCP private-address / DNS-rebinding**: `mcphttp`, MCP policy and
  discovery were not edited; no Phase 9 code opens an MCP connection.
- **F3 — Windows evidence directory fsync**: `evidence/` and its store were not
  edited; Phase 9 writes jobs/sequences through the existing DB layer only.

Every behavioural change in this phase is confined to the files listed in §2.
