# Phases 0–5 — Test results

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

Date: 2026-11-21. Host: Windows 11, Go 1.26 toolchain, no PostgreSQL and no Docker
available. Every result below is what was actually observed; skipped tests are
reported as skipped, not as passed.

> **Later run (same day), §24:** a local PostgreSQL 16 became available through
> `ARTEX_PG_DSN`, so the database-backed suites were executed and the test debt
> from the audit was repaired. The "no PostgreSQL" statements in §3–§23 describe
> the earlier environment only; §24 supersedes them. F1, F2 and F3 remain
> **deferred findings, not fixed issues**.

## 1. Build and static checks

| Command | Result |
| --- | --- |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `gofmt -l` over changed Go files | clean |
| `bash -n install.sh` | PASS |

Phase 1 was re-verified after the `verify_finding` tool was added: `go build
./...` PASS, `go vet ./...` PASS, gofmt clean over every touched file. Phase 2
was re-verified the same way after `secretscan/` and `secret_scan` were added.
Phase 3 was re-verified the same way after the CVSS v4 scorer, manifest
discovery and scanner status changes.

## 2. Phase 0 unit tests (run, passed)

```text
go test ./server/ -run 'TestParseCORSOrigins|TestCORSAllowlist|TestCookieCSRFGuard|
  TestTargetGateDefault|TestValidateMCPShape|TestMCPDestinationPolicy|
  TestMCPStdioAllowlist|TestMCPDialGuardBlocksMetadata' -count=1 -v
→ all PASS (TestCORSAllowlist 6 subtests, TestCookieCSRFGuard 6 subtests,
  TestValidateMCPShape 17 subtests, others single)

server/auth_query_token_test.go           PASS (5 tests, 18 subtests; run explicitly)
db TestFindingDedupKey                    PASS
agent TestCredentialOverviewOmitsPassword PASS
```

These cover Phase 0.1–0.4 and 0.7 deterministic logic without a database.

`TestTargetGateDefault` was re-run after the operator changed the policy to
opt-in: omitted/null stays **off**, explicit `true` turns the gate on, explicit
`false` stays off. The PostgreSQL-gated `TestCreateTaskAcceptsTargetGate` was
updated to expect `false` for an omitted field; it skips on this host and must
be run in CI.

## 3. Database-backed tests: SKIPPED here

The host has no PostgreSQL (`ARTEX_PG_DSN` unset, no `db/config.json`) and no
Docker, so every DB test skips itself via the package's `SkipPGUnavailable`
guard. Confirmed with `-v`, e.g.:

```text
--- SKIP: TestRecordFindingDedupAdmission (db/finding_dedup_test.go:36)
    postgres unavailable (no database config found ...)
--- SKIP: TestLLMRecordBodiesSealedAtRest (db/llm_records_secrets_test.go:13)
```

DB tests added or touched in Phase 0 that must run in CI (PostgreSQL configured):

| Test | What it proves |
| --- | --- |
| `db.TestLLMRecordBodiesSealedAtRest` | bodies sealed on write, ciphertext on disk, clear read-back, legacy plaintext backfilled |
| `db.TestRecordFindingDedupAdmission` | duplicate admission returns the existing row/node, distinct issues still insert, Dedup-off appends |
| `db` archive round-trip (`TestTaskArchive…`) | streamed `llm_records` rows survive archive/restore through the secret layer |
| `server.TestCreateTaskAcceptsTargetGate`, `server.TestTargetGateLiveSwitch` | operator default gate state through the real DB path (already existing, updated expectations) |

## 4. Full suite (observed)

```text
go test ./... -count=1
ok   archivestore, cmd/artex, config, db, egress, evidence, guard, intercept,
     llmpool, llmrec, mcphttp, notify, report, sidequestion, traffic,
     traffic/rewrite
FAIL agent    — TestOpenScanOutputConfinement
FAIL depscan  — TestScanTimeout
FAIL server   — TestExecPython, TestSkillRelPath
```

None of the failures touch Phase 0 code. Triage:

- `server/TestExecPython`: `python` on this host is the Microsoft Store stub
  (`exit status 9009`, "Python was not found"). Environment.
- `server/TestSkillRelPath`: `filepath.Join` yields `references\notes.md` on
  Windows while the test asserts POSIX separators. Platform-only; passes on Linux.
- `agent/TestOpenScanOutputConfinement`: creating a symlink needs a privilege this
  Windows user does not hold ("A required privilege is not held by the client").
  Environment.
- `depscan/TestScanTimeout`: failed in the parallel full run, then
  `go test ./depscan/ -run TestScanTimeout -count=1` → PASS. Timing-flaky under
  load; not a Phase 0 regression.

## 5. Not verified here (and not claimed)

- Docker image build, `HEALTHCHECK` and compose startup: Docker is not installed
  on this host. The Dockerfile/instantiation changes are static-only here; they
  must be exercised on a Docker host.
- Web build/lint: `web/` was not modified in Phase 0 except one comment in
  `web/src/lib/api.ts`; `node_modules` is absent, so no web build was run.
- End-to-end UI flows: no browser/app run was performed on this host.

## 6. Behavioural checks performed without a database

- `server/auth_query_token_test.go`: query tokens rejected on ordinary routes,
  accepted only on the three SSE paths, header precedence, Approver rejection.
- `server/cors_test.go`: allowlist parsing rejects `*`, paths, userinfo, query;
  cross-origin preflight/disallowed 403; same-origin and no-Origin pass; cookie
  mutations blocked by cross-origin `Origin` / `Sec-Fetch-Site: cross-site`;
  Bearer requests exempt.
- `server/mcp_policy_test.go`: 17 shape cases; destination policy for
  public/private/loopback/metadata; stdio allowlist matching; dial guard refuses
  metadata literal while a real loopback listener still connects.
- `db/finding_dedup_test.go` unit half: key stability under case/space/sort/dup
  ids, and distinctness across task, class, name and asset set.

## 7. Phase 1 — verification engine (run, passed)

```text
go test ./verification/ -count=1 -v
→ ok  github.com/Autumn-27/artex/verification  2.580s   (all tests PASS)
```

Covered without a database (fake `Sender`): policy selection per class;
reflection confirmed / escaped / absent; error-signature confirmed and
pre-existing; open-redirect confirmed; timing confirmed over 3 alternating
samples; differential POE 3; proof present in the baseline → rejected;
intrusive probe without approval → `not_tested` **with zero requests sent**;
OOB confirmed with token substitution; OOB without approval → `not_tested`;
timeout → `verification_failed` (never rejected or confirmed); cancellation and
gate refusal → `not_tested`; missing baseline → `not_tested`; credential header
redaction; >64 KiB evidence truncation.

```text
go test ./agent/ -run 'TestVerifyFinding|TestVerificationSender|TestDomainToolsDeclareNoTarget' -count=1 -v
→ all PASS
```

Covered: `verify_finding` present in worker/planner/main-agent tool sets and
default-bound to `auto`/`pentest`; refusal without a task context; the tool
sender's direct exchange, `NoRedirect` (302 kept, `Location` read), redirect
following, 1 MiB body cap and invalid-URL `RefusedError`; schema requires
`baseline`; the domain-tool no-target invariant still passes with
`verify_finding` documented as a network tool.

## 8. Phase 1 database tests: SKIPPED here

No PostgreSQL on this host, so every `TestVerification*` in
`db/finding_verification_runs_test.go` skips via `SkipPGUnavailable`:

```text
--- SKIP: TestVerificationConfirmedPOE3MarksVerified
--- SKIP: TestVerificationConfirmedBelowPOE3StaysUnverified
--- SKIP: TestVerificationRejectedBecomesFalsePositive
--- SKIP: TestVerificationRejectedDoesNotDowngradeVerified
--- SKIP: TestVerificationConfirmedSupersedesFalsePositive
--- SKIP: TestVerificationFailedIsNotANegative
--- SKIP: TestVerificationWrongTaskRejected
```

These must run in CI with `ARTEX_PG_DSN` configured; they are not claimed as
passing. They cover the verdict→finding mapping, the no-downgrade rules, the
wrong-task rejection and newest-first listing.

## 9. Full suite after Phase 1 (observed)

```text
go test ./... -count=1
ok   verification, db, egress, evidence, guard, intercept, llmpool, llmrec,
     mcphttp, notify, report, sidequestion, traffic, traffic/rewrite,
     archivestore, cmd/artex, config
FAIL agent    — TestOpenScanOutputConfinement (environment: symlink privilege)
FAIL depscan  — TestScanTimeout (flaky under parallel load; standalone → PASS)
FAIL server   — TestExecPython (Store python stub), TestSkillRelPath (POSIX path)
```

Same four pre-existing environment failures recorded for Phase 0; none touch
verification code. No Phase 1 test fails, and every skip is listed with its
reason above.

## 10. Phase 2 — secret intelligence (run, passed)

```text
go test ./secretscan/ -count=1 -v
→ ok  github.com/Autumn-27/artex/secretscan  1.153s   (13 tests PASS)
```

Covered without a database: all 49 corpus rules compile and each names its
pinned upstream file; a duplicate rule id or an uncompiled rule fails the load;
PKCS#8, RSA and OpenSSH PEM headers match (the four rules that do not use `(?x)`
keep their literal spaces — a conversion that strips them makes the rules dead,
so this is pinned by a test); AWS key detection with file/line/column, `[4,4]`
head/tail redaction, salted `sha256("artex-secret:"+value)` hash, evidence that
shows the redaction and not the value, and the fixed severity/confidence;
entropy gate rejects a 32-character all-`a` value at 3.5 while keeping a
high-entropy one; the same value twice is one finding and two distinct values
are two; vendor directory, binary content and oversized file are skipped and
counted; paths are relative to the scan root; a cancelled context returns
`context.Canceled`; the finding cap truncates the walk; the severity table;
two credentials on one line do not leak into each other's evidence;
scanning a directory as a file fails; the JSON of the findings contains neither
the value nor an unsalted digest.

```text
go test ./agent/ -run 'TestSecret|TestDomainToolsDeclareNoTarget' -count=1 -v
→ all PASS
```

Covered: `secret_scan` is seeded with a description and schema for `worker` and
`pentest`; an end-to-end scan through the tool returns `secrets_found`, the rule
id, the path relative to the working directory and the severity, and the entire
tool output does not contain the raw value; a clean tree returns `no_secrets`;
`../keys` and an absolute path outside the run are refused; finding name,
summary and evidence never carry the raw value and do carry the salted hash; the
domain-tool no-target invariant still passes (`secret_scan` is in the gate's
no-target list — a path is not a connection).

No database-backed test was added for Phase 2: recording uses the same
`RecordFinding` path as `dependency_scan` (already covered by
`db.TestRecordFindingDedupAdmission`, which skips here). Recording itself is
therefore **not** claimed as verified on this host.

## 11. Full suite after Phase 2 (observed)

```text
go test ./... -count=1
ok   secretscan, verification, db, egress, evidence, guard, intercept, llmpool,
     llmrec, mcphttp, notify, report, sidequestion, traffic, traffic/rewrite,
     archivestore, cmd/artex, config
FAIL agent    — TestOpenScanOutputConfinement (environment: symlink privilege)
FAIL depscan  — TestScanTimeout (flaky under parallel load; standalone → PASS)
FAIL server   — TestExecPython (Store python stub), TestSkillRelPath (POSIX path)
```

The same four pre-existing environment failures; none touch secret-scanning
code. `go test ./depscan/ -run TestScanTimeout -count=1` → PASS again.

## 12. Phase 3 — CVSS v4 verified against the official implementation

```text
node /tmp/cvss_oracle.js
→ vectors: 104976   (all CVSS v4.0 base vectors)
  CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N → 9.3   (macro 000200)
  CVSS:4.0/…/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N                          → 0     (no impact)
  CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L    → 1

CVSS_V4_ORACLE=… go test ./depscan/ -run TestCVSSV4OracleExhaustive -v
→ verified 104976 base vectors — PASS
```

An initial implementation differed on 95,202 vectors; the cause was that the
severity-distance step reads CR/IR/AR, which the base metric map does not carry.
Applying the specified defaults (`E=A`, `CR=IR=AR=H`) fixed it and the
exhaustive comparison then matched on every vector. The committed fixture
(`depscan/testdata/cvss_v4_vectors.json`) pins one vector per reachable
MacroVector (36), with scores taken from the official implementation.

## 13. Phase 3 — dependency scanner tests (run, passed)

```text
go test ./depscan/ -count=1 -v
→ ok  github.com/Autumn-27/artex/depscan   31 test functions PASS
   (TestCVSSV4OracleExhaustive SKIP: CVSS_V4_ORACLE not set)

go test ./agent/ -run 'TestDependency|TestIngestSARIF|TestResolveDepPath' -count=1
→ ok  github.com/Autumn-27/artex/agent    all PASS
```

Covered without a database: v4 fixture and known examples; malformed v4
rejection; one vector per reachable MacroVector; manifest discovery with nested
paths, skip directories and sorted output; unsupported for an empty tree and an
unknown explicit lockfile; `incomplete` for a mixed run with `partial: true`;
completed-target findings still listed but not recorded; SHA-256 pin match,
mismatch (binary never executed) and malformed digest; unsupported major
version; v1/v2 argv shape; and the pre-existing failure, timeout, truncation,
environment and path-confinement tests. The agent tests prove the tool reports
`manifests`, maps an empty tree to `unsupported`, and refuses to record for an
`incomplete` scan.

Recording to PostgreSQL is **not claimed** as verified on this host: there is
no database, and the shared `RecordFinding` path is covered by the
`db.TestRecordFindingDedupAdmission` test that skips here.

## 14. Full suite after Phase 3 (observed)

```text
go test ./... -count=1
ok   depscan, secretscan, verification, db, egress, evidence, guard, intercept,
     llmpool, llmrec, mcphttp, notify, report, sidequestion, traffic,
     traffic/rewrite, archivestore, cmd/artex, config
FAIL agent    — TestOpenScanOutputConfinement (environment: symlink privilege)
FAIL server   — TestExecPython (Store python stub), TestSkillRelPath (POSIX path)
```

`depscan/TestScanTimeout` passed in the Phase 3 full run. `agent` shows only the
known Windows symlink-privilege failure; no Phase 3 test fails. One earlier
full-suite run showed `TestGuardPanicConvertsPanicToToolError` in the log while
the test itself passed in isolation and in the next full run; the panic is the
test's intentional recovered panic, and the failure did not reproduce.

## 15. Phase 4 — attack graph (run, passed)

```text
gofmt -l attackgraph agent/attack_graph_tool.go agent/attack_graph_tool_test.go \
  agent/tools.go db/attack_graph.go db/attack_graph_test.go        → clean
go build ./...                                                      → PASS
go vet ./attackgraph ./agent ./db ./intercept                       → PASS

go test ./attackgraph/ -count=1 -v
→ ok  github.com/Autumn-27/artex/attackgraph   14 test functions PASS

go test ./agent/ -run 'TestAttackGraph|TestDomainToolsDeclareNoTarget' -count=1
→ ok  github.com/Autumn-27/artex/agent   PASS

go test ./attackgraph/ ./agent/ ./db/ ./intercept/ -count=1
→ ok attackgraph, ok db, ok intercept; agent fails only the known
  TestOpenScanOutputConfinement (Windows symlink privilege)
```

Covered without a database: grounded path root → subdomain → service →
endpoint (4 steps, cost 1.3, confidence 0.95, score 3.69); credential as an
impact target reached through a verified finding; verified findings ranked by
best path; an unverified finding scored as a hypothesis and never as
compromise; false-positive, retest-fixed and orphan findings excluded with
reasons and creating no edges; reachable-without-findings reported as
`reachable=true, compromised=false, path_index=-1`; no edge from speculation
(exactly the one recorded finding edge); app assets impact-only and never entry
points; bounded, distinct alternatives; deterministic deep-equal rebuild;
limits setting `truncated` with notes; empty input; per-state confidence; impact
classification. The agent tests cover seed binding (planner/mainagent/pentest,
not worker), the ranked/hypothesis/credential output, `include_excluded:false`,
cross-task `task_id`, the task requirement outside a task, and the
unavailable-store error.

An initial failure was a test expectation, not the engine: with `max_paths:3`
the three compromised routes filled the display cap and the hypothesis route was
not emitted, so no hypothesis was listed. The engine behaviour (compromised
paths first, cap enforced, `truncated` noted) is intended; the test now asks for
10 paths.

## 16. Phase 4 database test: SKIPPED here

`db.TestAttackGraphInputLoadsTaskFacts` skips via `SkipPGUnavailable`: no
PostgreSQL on this host. It must run in CI with `ARTEX_PG_DSN` configured and is
**not** claimed as passing here. It creates a task, five assets, a verified
finding with evidence, a retest-fixed finding and a credential with a fake
password, then checks the loader fields, the exclusion of the retest-fixed
finding, and that only the verified finding is ranked.

## 17. Full suite after Phase 4 (observed)

```text
go test ./... -count=1
ok   attackgraph, secretscan, verification, db, egress, evidence, guard,
     intercept, llmpool, llmrec, mcphttp, notify, report, sidequestion,
     traffic, traffic/rewrite, archivestore, cmd/artex, config
FAIL agent    — TestOpenScanOutputConfinement (environment: symlink privilege)
FAIL depscan  — TestScanTimeout (flaky under parallel load; standalone → PASS)
FAIL server   — TestExecPython (Store python stub), TestSkillRelPath (POSIX path)
```

`depscan/TestScanTimeout` failed in the parallel full run and passed with
`go test ./depscan/ -count=1` immediately afterwards — the same timing flake
recorded since Phase 0. The agent panic stack in the log is
`TestGuardPanicConvertsPanicToToolError` intentionally recovering its own panic;
that test passes. No Phase 4 test fails.

## 18. Phase 5 — smart fix planner (run, passed)

```text
gofmt -l remediation agent/fix_plan_tool.go agent/fix_plan_tool_test.go \
  agent/attack_graph_tool.go agent/tools.go agent/tools_insert.go \
  agent/toolcatalog.go intercept/target_extract.go                 → clean
go build ./...                                                      → PASS
go vet ./remediation ./agent ./intercept                            → PASS

go test ./remediation/ -count=1 -v
→ ok  github.com/Autumn-27/artex/remediation   9 test functions PASS

go test ./agent/ -run 'TestFixPlan|TestDomainToolsDeclareNoTarget' -count=1
→ ok  github.com/Autumn-27/artex/agent         PASS

go test ./report/ -run TestMarkdownRemediationPlan -count=1
→ ok  github.com/Autumn-27/artex/report        PASS
```

Covered without a database: choke-point selection by weighted incremental
coverage (compromised paths weigh twice a hypothesis path); root-cause grouping
of same-class findings across assets into one action, carrying the highest raw
severity and generic non-destructive guidance; garbage-class findings still
getting a `verify_and_fix` action with no invented CVE; retest `fixed` →
`verified_fixed`, `reproduced` → `regressed`, `inconclusive` →
`retest_inconclusive`, no retest → `pending_retest`; disposed findings skipped
with reasons and no actions; dependency order placing the upstream fix before a
deeper fix on the same path; `max_items` truncation setting `truncated`, noting
the cut and listing uncovered paths; determinism; empty input. Agent tests
cover seed bindings (planner/mainagent/pentest, not worker), the ordered
SQLi/XSS plan with compromised and hypothesis coverage, skipped-list opt-in,
the absence of any `verified_fixed` claim without evidence, cross-task
`task_id`, the task requirement outside a task, and the unavailable-store error.

The report test proves the optional remediation section renders the status,
closed paths, findings and guidance, and that a nil plan leaves the report
unchanged. Two implementation defects were found by these tests and fixed:
actions were returned in grouping-key order rather than plan order before
truncation, and referenced asset ids were dropped when the input had no
matching asset row. The `GET /api/report` wiring builds the plan on demand; a
planner error is logged and the report still renders.

## 19. Full suite after Phase 5 (observed)

```text
go test ./... -count=1
ok   remediation, attackgraph, depscan, secretscan, verification, db, egress,
     evidence, guard, intercept, llmpool, llmrec, mcphttp, notify, report,
     sidequestion, traffic, traffic/rewrite, archivestore, cmd/artex, config
FAIL agent    — TestOpenScanOutputConfinement (environment: symlink privilege)
FAIL server   — TestExecPython (Store python stub), TestSkillRelPath (POSIX path)
```

`depscan/TestScanTimeout` passed in this run. No Phase 5 test fails; the two
failures are the same environment limitations recorded for Phases 0–4.

## 20. Phase 6 — stateful HTTP sequences (run, passed)

```text
gofmt -l agent/http_sequence_tool.go agent/http_sequence_tool_test.go httpseq \
  traffic/capturetag.go traffic/capturetag_test.go server/manager.go \
  server/task_llm.go server/assembly.go server/server.go      → clean
go build ./...                                                 → PASS
go vet ./agent ./httpseq ./traffic ./server                    → PASS

go test ./httpseq/ -count=1
→ ok  github.com/Autumn-27/artex/httpseq   11 test functions PASS

go test ./traffic/ -count=1
→ ok  github.com/Autumn-27/artex/traffic   53 s, full suite PASS
  (includes new TestCaptureTagBindsRecordedExchange through the real proxy)

go test ./agent/ -run 'TestHTTPSequence|TestDomainToolsDeclareNoTarget|TestTargetGate' -count=1
→ ok  github.com/Autumn-27/artex/agent     PASS

go test ./traffic/ ./httpseq/ -count=1
→ ok traffic, ok httpseq
```

The httpseq tests prove: an extracted csrf token is rendered into the next
step's body and both traffic ids are carried; an extraction miss, a sender
error, an unknown variable and a cancelled context each stop the run before
later steps; invalid methods, headers, templates, patterns and limits are
rejected before anything is sent; relative/non-http URLs are never sent; step
count is capped; previews mask extracted values with `[redacted]`, including a
token echoed by a later page; cookie names (values withheld) and `Location` are
reported.

The agent tests run two real requests against an `httptest` login server: the
session cookie set by step 1 is sent on step 2, the csrf token is extracted and
rendered, both steps return a `traffic_id` with `recorded:true`, the preview
contains the page content, and the flattened result contains neither the cookie
value nor the extracted token. Without capture the tool refuses, naming traffic
capture; on an extraction miss only one request is sent; the tool is present in
the planner, mainagent and worker sets and in the pentest seed with description
and schema.

The traffic test drives the real recording proxy: a registered tag sent on one
request resolves to that exchange's id; the target never receives the header;
the recorded request text does not contain it; an unregistered 32-hex tag binds
nothing; a tag used twice keeps the first exchange (the `sync.Once` guard);
and a request that bypasses the proxy leaves the tag unresolved so the wait
expires instead of binding a wrong id.

One test expectation was corrected during the phase: the agent test's POST had
no `Content-Type`, so the test server's `ParseForm` saw no body; the test now
sends the form type. `TestDomainToolsDeclareNoTarget` now exempts
`http_sequence` alongside `verify_finding`, because both are network tools whose
URLs are targets the gate must scan. The preview redaction was widened from
"values extracted by this step" to "every known value", after a review showed a
token echoed by a later page would otherwise reach the model.

## 21. Full suite after Phase 6 (observed)

```text
go test ./agent ./server ./db ./verification ./attackgraph ./remediation \
  ./report ./secretscan ./intercept ./guard ./egress -count=1
ok   db, verification, attackgraph, remediation, report, secretscan,
     intercept, guard, egress
FAIL agent    — TestOpenScanOutputConfinement (environment: symlink privilege)
FAIL server   — TestExecPython (Store python stub), TestSkillRelPath (POSIX path)
```

The three failures are the same environment limitations recorded for Phases 0–5;
no Phase 6 test fails. `go build ./...` and `go vet` over the touched packages
pass. No database test was added in this phase: the capture tag lives in memory,
and evidence binding reuses the Phase 1 binding tests (which skip here without
`ARTEX_PG_DSN`).

## 22. Phase 7 — curated CVE knowledge (run, passed)

```text
go build ./...                                          PASS
go vet ./agent ./cvekb ./db ./intercept                 PASS
go test ./cvekb/ -count=1                               ok  10/10 PASS
go test ./agent/ -run 'TestCVE|TestDomainToolsDeclareNoTarget' -count=1
                                                        ok  8/8 PASS
```

The cvekb suite covers version ordering, half-open range evaluation, strict
corpus validation, the Apache 2.4.49/2.4.50/2.4.51 boundary, the Log4j OOB
template, a finding-only match (template but no target), unknown-version
`review`, alias precision (Tomcat ≠ httpd), filters/limit and determinism
(two deep-equal runs with sorted output). The agent suite proves the tool is
seeded for planner/mainagent/pentest and not worker, returns the corpus block
with digest and counts, never presets `approve_intrusive`/`approve_oob`, gives
a finding-driven match even without a technology fingerprint, requires a task,
reports an unavailable store and surfaces a loader failure, and honours the
CVE/product filters (a 2.4.49 asset is not_affected for CVE-2021-42013 and is
filtered out by default).

`TestDomainToolsDeclareNoTarget` also passes with `cve_lookup` on the
`intercept.noTargetTools` allowlist: the tool names no target of its own.

A full `go test ./agent/` run was also executed. The only failure is the same
pre-existing environment limitation recorded since Phase 0:
`TestOpenScanOutputConfinement` cannot create a symlink on this Windows host
("A required privilege is not held by the client"). No Phase 7 test fails.

No database test was added: `CVEMatchInput` is a two-query read over asset and
finding columns that the attack-graph loader already exercises structurally;
its SQL requires PostgreSQL, which is absent here. The tool is tested through
`SetCVELoader`, and the SQL is exercised by the same tables/indexes as
`AttackGraphInput`.

## 23. Phase 8 — AI engine safeguards and budgets (run, passed)

Commands run from the repository root on 2026-11-21:

```
gofmt -l agent/budget_provider.go agent/budget_provider_test.go \
        agent/tool_input_guard.go agent/tool_input_guard_test.go \
        db/finding_validate.go db/finding_validate_test.go
go build ./...
go vet ./agent ./db ./server
go test ./agent/ -run 'TestTaskBudget|TestWithTaskBudget|TestTaskRemaining|TestToolInputGuard|TestRequiredNames' -count=1
go test ./db/ -run 'TestNormalizeFindingInput' -count=1 -v
go test ./...
```

Results:

- `gofmt -l` printed nothing; `go build ./...` and `go vet ./agent ./db
  ./server` completed without diagnostics.
- The targeted `agent` run passed all 15 selected tests: 7 budget-provider
  tests (nil-ledger and intent-only passthrough; remaining counts metered calls
  and ignores the wrap-up reserve; output cap clamped to remaining; a caller's
  smaller cap kept; token refusal on both Complete and Stream with zero inner
  calls; turn refusal naming the dimension; Stream clamp/forward) and 8
  tool-input-guard tests (valid call; missing required; unknown enum listing the
  allowed values; array/string/number roots rejected; 4 MiB oversize rejected
  with no handler run; unknown properties tolerated; empty input without a
  required list; `required` read in both `[]string` and `[]any` forms).
- The `db` run passed all 6 `TestNormalizeFindingInput*` tests (accept/fold;
  severity accept `critical|high|medium|low` plus case folding and reject `""`,
  `info`, `informational`, `none`, `unknown`; summary required; legacy empty
  vulnclass accepted; per-field bounds; NUL rejection).
- The full `go test ./...` run passed every package except the known
  environment failures recorded since Phase 0, all unrelated to this phase:
  `agent/TestOpenScanOutputConfinement` (Windows symlink privilege),
  `server/TestExecPython` (python stub), `server/TestSkillRelPath` (POSIX path).
  `db` tests skip their PostgreSQL cases without `ARTEX_PG_DSN`; the new
  database test package `TestNormalizeFindingInput*` needs no database.

No test was skipped to produce these results and no failure was suppressed.
The full run of `./agent/` after the change contains no new failure: the panic
stack printed by `TestGuardPanicConvertsPanicToToolError` is the intentional
`log.Printf` + `debug.Stack()` of the panic guard, and that test passes.

## 24. Remaining test debt and end-to-end validation (2026-11-21, PostgreSQL 16.15 available)

This section records a second run on the same host later that day, after a local
PostgreSQL 16.15 instance became reachable through `ARTEX_PG_DSN`
(`postgres://postgres@localhost:5432/postgres?sslmode=disable`, password from
`pgpass.conf`; database `postgres_db` created by the test harness). Go 1.26.10,
Windows 11. Docker is still absent. Nothing in this section changes F1, F2 or
F3: those three audit findings remain **deferred and unfixed**.

Commands were run from the repository root with `ARTEX_PG_DSN` exported:

```
gofmt -l <changed files>                                  → nothing
go build ./...                                            → PASS
go vet ./db ./agent ./server ./depscan                     → PASS
ARTEX_PG_DSN=… go test ./db/ -count=1                      → ok  db  255.186s
ARTEX_PG_DSN=… go test ./... -count=1                      → see 24.3
```

### 24.1 Repairs made (tests and two comments only)

No production behaviour, schema, migration or security control was changed. The
three deferred areas were not touched.

| File:line | Change | Why |
| --- | --- | --- |
| `db/migrate_test.go:141` | applied-migration expectation extended to `0009_finding_dedup.sql` and `0010_finding_verifications.sql` (versions 1–10) | the list stopped at 0008 and failed on a correct schema; per-file SHA-256 checksum verification is unchanged |
| `db/evidence_rewrite_flag_test.go:104` | pre-0008 fixture now applies only names `< "0008"` | it previously skipped only the `0008_` prefix, so 0009/0010 were applied before 0008 and Open correctly refused the out-of-order replay |
| `agent/finding_recorder_test.go:52` | repeated report now expects `finding already recorded:` / `Deduplicated:true`, same finding and node ids, and `findings` row count 1 | the old expectations predated idempotent admission and would have allowed a duplicate insert |
| `agent/finding_reasoning_test.go:54` | the two fixture findings get distinct names | a shared identity is now admitted idempotently, so the second call reused the first row instead of storing its own reasoning |
| `db/finding_dedup_test.go:107` | new `TestRecordFindingDedupBindsEvidence` | proves a duplicate report rebinds its prepared traffic evidence to the existing finding (2 bindings, 1 finding row) |
| `server/secrets_api_test.go:25` | fixture MCP row carries a valid operator URL `http://127.0.0.1:9` | `validateMCPShape` correctly rejects the old empty URL; validation itself was **not** weakened |
| `server/task_outcome_test.go:20` | server starts before `CreateTask` | a task present at `New()` is admitted to the engine, which settles a goalless task to `done` once an LLM is configured; creating it afterwards keeps the card's documented pre-admission `created` state. Engine code unchanged |
| `depscan/scanner_test.go:170` | timeout test uses an already-expired deadline and a runner that returns `context.DeadlineExceeded` | the old 5 ms timer raced Windows clock granularity; `classifyRun` timeout semantics unchanged |
| `db/attack_graph_test.go:23,29-32` | fixture domains unique per run; `d.Close` moved into `t.Cleanup` registered before the row cleanup | `uq_av2_root_domain` is global and the test database persists across runs; `defer d.Close()` ran before `t.Cleanup`, so the row deletes silently hit a closed handle and fixtures leaked from every run (the next run then failed with `duplicate key value violates unique constraint "uq_av2_root_domain"`) |
| `server/dto.go:66`, `server/server.go:1713` | stale "on by default" / "default for new campaigns" comments corrected to "off unless explicitly enabled" | comments contradicted `targetGateDefault` |

The leaked `graph-…example.test` assets, credentials and tasks from earlier
failed runs of the attack-graph fixture were removed from the local test
database after confirming they had no remaining references.

### 24.2 Targeted results (run, passed)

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

go test ./depscan/ -run TestScanTimeout -count=1 -v
→ PASS

ARTEX_PG_DSN=… go test ./db/ -count=1
→ ok db 255.186s   (whole package, PostgreSQL-backed)

ARTEX_PG_DSN=… go test ./db/ -run TestAttackGraphInputLoadsTaskFacts -count=1   (run twice)
→ ok db 5.665s / ok db 5.247s, no fixture rows left behind
```

### 24.3 Full suite (observed)

`ARTEX_PG_DSN=… go test ./... -count=1` (13:17–13:26):

```
ok   archivestore 18.656s      ok   attackgraph 1.108s     ok   cmd/artex 1.151s
ok   config 0.870s             ok   cvekb 1.199s          ok   depscan 1.162s
ok   egress 6.265s             ok   guard 29.801s         ok   httpseq 3.697s
ok   intercept 56.528s         ok   llmpool 3.713s        ok   llmrec 1.974s
ok   mcphttp 12.418s           ok   notify 1.832s         ok   remediation 3.083s
ok   report 3.264s             ok   secretscan 2.099s     ok   sidequestion 1.697s
ok   traffic 115.707s          ok   traffic/rewrite 3.281s ok  verification 2.132s
FAIL agent 95.948s             FAIL db 380.952s            FAIL evidence 12.713s
FAIL server 381.043s
```

Failure classification, all verified from the log messages:

- **agent — 2 failures, Windows environment.** `TestOpenScanOutputConfinement`
  and `TestIngestScanOutputPG` cannot create a symlink ("A required privilege is
  not held by the client").
- **db — 1 failure, repaired fixture (not a product defect).**
  `TestAttackGraphInputLoadsTaskFacts`: `duplicate key value violates unique
  constraint "uq_av2_root_domain"` from leaked fixtures in the persistent test
  database. After the repair in 24.1 the whole package passes
  (`ok db 255.186s`).
- **evidence — 5 failures, F3 (deferred).** `TestEvidenceBindingLifecycle`,
  `TestEvidenceAtomicFailuresAndLegacy`, `TestEvidenceConcurrentBindAndDelete`,
  `TestEvidenceGCGraceAndActiveRestore`, `TestEvidenceBindingRewrittenExchange` —
  every one fails on `sync <temp>\evidence\blobs\…: Access is denied.`
- **server — 18 failures:**
  - 12 × F3 (deferred): `TestFindingTrafficAPIAndExport`,
    `TestFindingTrafficArchiveV3RoundTripAndRetry`,
    `TestFindingTrafficUTF8SegmentsAndInheritedWrites`,
    `TestVerificationProofPOE3MissingQuoteUnverified`,
    `TestVerificationProofPOE3ExactQuoteVerified`,
    `TestVerificationShortQuoteUnverified`,
    `TestVerificationOldStyleCallUnverifiedWithoutError`,
    `TestVerificationUnreadableStoreNotAssessedReportSaved`,
    `TestVerificationRejectsOutOfRangePOE`,
    `TestFindingWorkflowAutoHintToPlannerAndSetting`,
    `TestFindingWorkflowReporterBindsBeforeWritingReport`,
    `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` — all
    `sync …: Access is denied.`
  - 3 × PowerShell 5.1 environment (the fixture command uses `&&`, which this
    shell rejects): `TestCustomCommandRenderedTargetGated`,
    `TestBypass_CustomScriptToolTargetNotGated` (also Python Store stub),
    `TestGateOffTaskIsUnchanged`.
  - `TestExecPython` (Microsoft Store python stub, exit 9009) and
    `TestSkillRelPath` (Windows `\` vs POSIX `/`) — environment.
  - 1 × F1 (deferred): `TestSpawnedTaskInheritsGateFromCaller/no_scope,_parent_ref_names_a_gated_task`
    → `spawned task gate = true, want false` (`server/target_gate_flag_test.go:293`).

No failure remains that belongs to the repaired test debt. Every red test is
either an environment limitation of this host or one of the deferred findings.

### 24.4 Deferred findings — explicitly NOT fixed

These were not modified, refactored or worked around in this run.

| ID | Area | Evidence in this run | Status |
| --- | --- | --- | --- |
| **F1** | Spawn target gate | `TestSpawnedTaskInheritsGateFromCaller/no_scope,_parent_ref_names_a_gated_task` fails: `spawned task gate = true, want false` (`server/target_gate_flag_test.go:293`) | **Open / deferred.** `server/orchestration.go:316` untouched |
| **F2** | MCP dial-time private-address allowance | No runtime test exercises DNS rebinding. Existing MCP policy tests (shape, destination, stdio allowlist, dial guard) pass in the full run | **Open / deferred.** `server/mcp_policy.go` untouched |
| **F3** | Windows evidence fsync | 5 `evidence` + 12 `server` tests fail with `sync …: Access is denied.`; reproduced standalone (`go test ./evidence/ -run TestEvidenceBindingLifecycle`) | **Open / deferred.** `evidence/store.go:116` untouched |

### 24.5 End-to-end validation (local, authorized, isolated)

Setup: a server binary built from this tree, a dedicated scratch database, scratch
data/evidence/report directories and port 8799, with `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN` and `OPENAI_API_KEY` unset so no external LLM call could be
made. The server logged `no LLM provider configured — engine idle`. Only
`localhost` endpoints were used; no external target was contacted.

Verified through the HTTP API:

| Step | Result |
| --- | --- |
| `GET /api/health`, `GET /api/ready` | 200 |
| `GET /api/auth/status` before setup | 200, uninitialised |
| `POST /api/auth/init` with the setup token from the startup log | 200 |
| `POST /api/auth/login` with the initialised password | 200 + JWT |
| `GET /api/tasks` without a token | 401 |
| `POST /api/auth/login` with a wrong password | 401 |
| cross-origin mutation | 403 |
| `POST /api/tasks` (goal ≥ 80 chars naming a local target) | 201, response `target_gate: false` |
| `GET /api/tasks/{id}` | 200 |
| `GET /api/tasks/{id}/outcome` | 200, status `created` |
| `GET /api/report?task={id}` | 200 |
| `GET /api/tools` | 200, includes `attack_graph`, `cve_lookup`, `dependency_scan`, `fix_plan`, `http_sequence`, `secret_scan`, `verify_finding` |

**NOT RUN (stated, not claimed as passed):**

- Dashboard UI and every browser flow: the built binary contains no embedded web
  assets (`GET /` → 404) and `web/` has no installed dependencies on this host.
- Campaign planning/recon workflow and all agent tool execution
  (`verify_finding`, `secret_scan`, `dependency_scan`, `attack_graph`,
  `fix_plan`, `http_sequence`) and LLM-written report prose: these require an LLM
  provider, which was deliberately not configured.
- Evidence persistence through the API: blocked on this Windows host by F3, so
  it was not exercised end to end (the F3 tests above are the evidence).
- Linux, Docker image/compose and `-race`: not available on this host (no Docker,
  `CGO_ENABLED=0`), **NOT RUN**.

Cleanup was confirmed: the server process was terminated, the scratch database
was dropped and the scratch directories removed; no `artex%` database or `artex`
process remained.

### 24.6 Remaining limitations and readiness

- **Test debt:** closed. All four repaired areas pass, and the `db` package is
  green under PostgreSQL.
- **F1:** open. The spawn path still defaults a no-scope spawned task's gate to
  on; one test stays red. Must be fixed before any deployment.
- **F3:** open. Evidence binding is unusable on Windows; 17 tests stay red there.
  Fix it or declare Windows unsupported for evidence features.
- **F2:** open and unmodified. Residual DNS-rebinding/private-address reachability
  for agent-created MCP servers; resolve before exposing that capability.
- **Local lab E2E:** API startup, authentication, authorization, CORS, campaign
  creation, task outcome and report endpoints are verified. The LLM-driven work
  loop and the UI are not verified here.
- **Readiness:** still **conditional NO-GO** for production. A controlled Linux
  lab pilot is defensible only after F1 and F3 are fixed and the Docker/Linux
  smoke test (build, migrations, one campaign, evidence bind, report) passes;
  production additionally needs F2 resolved plus a real LLM-driven E2E run.

