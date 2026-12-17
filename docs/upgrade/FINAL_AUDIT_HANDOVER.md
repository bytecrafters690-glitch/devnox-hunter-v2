# FINAL IMPLEMENTATION AUDIT & HANDOVER — ARTEX upgrade program

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

- **Audit date:** 2026-11-21
- **Repository:** `<repository root>` (module `github.com/Autumn-27/artex`)
- **Branch / commit:** `main` / `e01c41e63c1df9ce3ef2746ebffedce8d9cfc26d` (baseline commit; no audit changes committed)
- **Auditor role:** Principal Go engineer / independent application-security reviewer
- **Nature of this document:** verification only. **No source file was modified during this audit.** The only file created is this one, as required by the audit brief.
- **Host:** Windows 10.0.22621, Go 1.26.10 toolchain, CGO disabled, no Docker, local PostgreSQL 16.15 available on `127.0.0.1:5432`, Node 24.18.0, Python absent.

> **How to read this document.** Every claim below is tied to a file/function or to a command that was actually executed. Where something could not be executed on this host it is marked **NOT RUN** with the reason. A phase is not marked complete because files exist; it is marked complete only when the code path and at least one executable test demonstrate the behaviour. The test runs performed here (including PG-backed runs) found failures that the earlier `TEST_RESULTS.md` (written under a no-database environment) could not see; they are reported in §3 and §4 without softening.

---

## 1. Phase classification

| Phase | Verdict | Basis (code + executable evidence) | Caveat |
| --- | --- | --- | --- |
| **0.1 Query-token auth** | **COMPLETE** | `server/auth.go:285` `extractTokenSource`, `:300` `isSSEPath`, `:317` `extractRequestTokenSource`, `:329` `requireAuth`; unit tests `server/auth_query_token_test.go` PASS; runtime: `GET /api/tasks?token=…` → **401**, `GET /api/logs/stream?token=invalid` → **401** | SSE *positive* path not exercised at runtime (no admin credential created) |
| **0.2 CORS / CSRF** | **COMPLETE** | `server/cors.go:22` `ParseCORSOrigins`, `:94` `cors`; wired at `cmd/artex/main.go:155`; `server/cors_test.go` PASS; runtime: allowed preflight → **204**, evil origin preflight → **403**, cookie POST from evil origin → **403**, same-origin cookie POST → **401** (token rejected, not blocked) | No wildcard; dev origins are the only default |
| **0.3 Target gate default OFF** | **PARTIALLY COMPLETE — regression** | API creation path correct: `server/server.go:1734` `targetGateDefault` (nil→off), `db/tasks.go:263`, `server/target_gate_default_test.go` PASS. **Spawn path wrong:** `server/orchestration.go:316` `gateState := true` (baseline used `nil`), so a spawned task from a caller with no scope is gated ON. PG test `TestSpawnedTaskInheritsGateFromCaller/no_scope…` FAILS (`gate = true, want false`) | Violates the operator's explicit "default OFF" instruction; functional, not a security weakening |
| **0.4 MCP security** | **PARTIALLY COMPLETE** | `server/mcp_policy.go:34/60/100/132/160/174/208`; callers `mcpdiscover.go:25`, `platform_tools.go:374,395`, `server_mgmt.go:1062`; `server/mcp_policy_test.go` PASS | Residual **Medium** gap: dial-time guard allows private/loopback (`mcpAddrBlocked(a, true)` at `:227`), so an agent-created "public-only" endpoint can be DNS-rebound to RFC1918. Metadata/link-local/unspecified/multicast remain blocked at dial |
| **0.5 Credential / LLM data protection** | **COMPLETE** | `db/secrets.go:96-102` registry additions, `:380` batched backfill; `db/commands.go:170/182/210/316`; `agent/tools_creds.go` overview now exposes `has_password` only; unit tests PASS; runtime log: "backfill encrypted 1 plaintext value(s)" | Key derivation untouched (diff shows no change to key logic) |
| **0.6 Container / install hardening** | **COMPLETE with documented deviation** | `Dockerfile:214` HEALTHCHECK; `install.sh`: `umask 077`, no `curl\|sh`, no automatic `usermod -aG docker`, Postgres bound to loopback; `docker-compose.yml`: `no-new-privileges`, required `POSTGRES_PASSWORD` | `cap_drop: ALL` deliberately **not** shipped; documented as an operator option (`docs/OPS.md:113-118`, `docs/upgrade/SECURITY_HARDENING.md:154`) |
| **0.7 Finding admission** | **COMPLETE** | `db/finding_traffic.go:403` `FindingDedupKey`, pre-check + `ON CONFLICT (dedup_key)`; `agent/tools.go:1524` returns "finding already recorded"; migrations 0009; `db/finding_dedup_test.go` PASS | Two agent tests still assert the old single-shot message (test debt, §3) |
| **1. Active verification engine** | **COMPLETE** | `verification/verification.go:39-59` seven deterministic states, `:323` `Run`, `:956` `redactHeader`; `db/finding_verification_runs.go:112/204`; tool `agent/verification_tool.go`; package test `ok github.com/Autumn-27/artex/verification`; tool tests PASS | Intrusive/OOB paths require flags/collector; no live target used |
| **2. Secret intelligence** | **COMPLETE** | `secretscan/` (49 rules, Apache-2.0 notice `secretscan/RULES_NOTICE.md`), `agent/secret_scan_tool.go:169` redacted findings only; `secretscan` tests PASS | AI classification off by default (as designed) |
| **3. Dependency intelligence** | **COMPLETE** | `depscan/` CVSS v4 (`cvss_v4.go`, `cvss_v4_table.go`), manifests, statuses; `depscan` tests PASS (one pre-existing Windows-timer flake, §3) | OSV-Scanner binary not bundled (pre-existing design) |
| **4. Attack graph** | **COMPLETE** | `attackgraph/attackgraph.go:384` `Build`, grounded edges only, `:668` exclusion, `:687` verified predicate; tool `agent/attack_graph_tool.go`; tests PASS | Read-only analytics |
| **5. Smart fix planner** | **COMPLETE** | `remediation/remediation.go:338` `Plan` (deterministic set-cover, retest authority); tool `agent/fix_plan_tool.go`; report section `report/report.go` `renderFixPlan`; tests PASS | Never marks a fix verified without retest evidence |
| **6. Stateful HTTP** | **COMPLETE** | `httpseq/httpseq.go:166/269/290`; `traffic/capturetag.go:37-61`; tool `agent/http_sequence_tool.go`; tests PASS (`httpseq`, `traffic`) | Refuses to run without capture; never returns secrets |
| **7. CVE knowledge** | **COMPLETE** | `cvekb/cvekb.go:294` `Lookup`, corpus version `2026.11.21-1` (11 curated entries), deterministic version compare; tool `agent/cve_knowledge_tool.go`; tests PASS | Hand-curated, no automatic updates (by design) |
| **8. AI engine safeguards** | **COMPLETE** | `agent/budget_provider.go:21/46` transport hard cap, `server/task_llm.go:808-809` wiring, `server/engine.go` no-retry on budget exhaustion, `agent/tool_input_guard.go:27`; `agent/budget_provider_test.go` + `tool_input_guard_test.go` PASS | Budgets are in-memory (documented) |

**Overall:** the eight feature phases exist and are wired end-to-end in code. The upgrade programme is **not clean**, however: one upgrade-introduced functional regression (0.3 spawn gate), one residual MCP policy gap (0.4), and a suite of stale tests that only fail when a database is present. See §3 and §10.

---

## 2. Claimed-feature verification

### 2.1 Tool registration (single catalog, three surfaces)

| Tool | Catalog membership | Agent lists |
| --- | --- | --- |
| `report_finding` (existing, now deduplicated) | `auto`, `pentest` | planner/worker/main |
| `verify_finding` | `agent/toolcatalog.go:60,64` | `agent/tools.go:2325`, `agent/tools_insert.go:689,748` |
| `secret_scan` | `agent/toolcatalog.go:64` | `agent/tools_insert.go:709` |
| `attack_graph` | `agent/toolcatalog.go:64` | `agent/tools.go:2315`, `tools_insert.go:733` |
| `fix_plan` | `agent/toolcatalog.go:64` | same as attack_graph |
| `cve_lookup` | `agent/toolcatalog.go:64` | same as attack_graph |
| `http_sequence` | `agent/toolcatalog.go:64` | `agent/tools.go:2328`, `tools_insert.go:692,748` |

`agent/BuiltinToolSeeds` unions these lists, so the catalog, the runtime tool set and the seeded DB rows agree.

### 2.2 Per-feature integration map

| Feature | Core code | How it works | Persistence / evidence |
| --- | --- | --- | --- |
| Verification | `verification.Run` sends a baseline+test pair through `verificationSender` (rendered-URL gate → redirect check → pinned dialer/egress, 1 MiB cap). Deterministic comparison, POE, intrusive/OOB approval. | `db/finding_verification_runs.go:112` inserts one row per probe (method, request/response, comparison, reasoning, limitations, evidence, error) and `:204` maps the outcome in the **same transaction**: confirmed ≥POE3→verified; confirmed <3→unverified w/ POE raise; rejected→false_positive; likely/suspected→unverified; else no-op. Credential headers redacted (`verification.go:956`). |
| Secret scan | `secretscan` corpus + entropy filter; `agent/secret_scan_tool.go` returns rule id, location, **redacted** value, salted SHA-256, entropy, confidence. | Findings recorded via the standard recorder (`recordSecretFindings`, `:169`), `vulnclass=secret`, dedup key applies. Raw value never returned/stored by the tool. |
| Attack graph | Grounded edges asset↔service↔endpoint↔credential↔finding; excluded states `false_positive/duplicate/ignored/fixed`; confidence tiers; bounded Dijkstra. | Read-only; no new source of truth. |
| Fix planner | Root-cause grouping, greedy set-cover choke points, deterministic ordering, status from retests only. | Read-only; report section states retest authority next to each action. |
| Stateful HTTP | One client + cookie jar; `{{var}}` substitution; regex extraction; redirects **not** followed; first failure stops the sequence. | Writes nothing itself; each step returns a real `traffic_id` via capture tags (`traffic/capturetag.go:43/61`), bound later through `report_finding traffic_refs` / `bind_finding_traffic`. Secrets/cookies never returned (names only). |
| CVE knowledge | Embedded corpus, product alias/range matching, **no** exploit code. | Read-only. |
| Budgets | `taskBudgetProvider` refuses at the transport boundary when task tokens/turns are exhausted, clamps `MaxTokens`; worker/planner/compactor all wrapped. | In-memory ledger re-seeded from `llm_usage` on restart (documented in `.env.example`). |
| Finding admission | `NormalizeFindingInput` limits + `FindingDedupKey` (task + normalized class/name + sorted asset ids) + partial unique index + `ON CONFLICT … DO NOTHING` race recovery. | Idempotent at the DB boundary; evidence rebinding on duplicate. |

### 2.3 Placeholders / stubs / mocks

A repository-wide scan of the new code for `TODO`, `FIXME`, `not implemented`, `stub`, `panic("TODO")` found **no stubs**. The only hit is a legitimate comment in `verification/verification.go:881` describing a placeholder in a probe template, not an unimplemented function. No production code path depends on a mock; test doubles are confined to `_test.go` files.

---

## 3. Testing evidence (actual commands and outcomes)

### 3.1 Build and vet

| Check | Command | Result |
| --- | --- | --- |
| Build | `go build ./...` (and `go build -o /tmp/artex_audit_bin.exe ./cmd/artex`) | **PASS** — 47,925,760-byte binary |
| Vet | `go vet ./...` | **PASS** — exit 0, empty output |
| Race | `go test -race ./attackgraph` | **NOT RUN** — `go: -race requires cgo`; `CGO_ENABLED=0`, no `gcc` on host |
| Docker build | `docker build` / `docker compose config` | **NOT RUN** — `docker` not installed |
| Frontend unit tests | `node --test scripts/polling.test.mjs` in `web/` | **NOT RUN** — `web/node_modules` absent; runner stops with `ERR_MODULE_NOT_FOUND` (imports `typescript`). No network install was attempted. |

### 3.2 `go test ./...` without a database (unit-only environment)

Command: `go test ./... -count=1`

- 25 packages **ok**, 3 packages have no test files.
- **FAIL** `github.com/Autumn-27/artex/agent` — one test: `TestOpenScanOutputConfinement` (`symlink … A required privilege is not held by the client`). Windows privilege limitation; the test file is untouched by the upgrade.
- **FAIL** `github.com/Autumn-27/artex/server` — `TestExecPython` (no Python on host, exit 9009) and `TestSkillRelPath` (Windows `\` vs `/`). Both are Windows-environment failures in untouched test files.
- **Flaky:** `depscan` passed in the full run; `TestScanTimeout` fails intermittently on this host — 1 failure in 5 isolated runs (`got "failed", want "timeout"`). The test body is unchanged from baseline (`git show HEAD:depscan/scanner_test.go:124`); it races a 5 ms context deadline against a 10 ms sleep, which Windows timer granularity resolves differently. Pre-existing, environment-specific.

### 3.3 `go test` with a real PostgreSQL (isolated scratch databases)

The host has PostgreSQL 16.15 reachable through the local `pgpass`. The audit created **only** new databases named `artex_audit*` / `artex_runtime_audit`; no pre-existing ARTEX database existed on this host (see §5) and none was touched. All scratch databases were dropped afterwards.

Command (password read from `pgpass`, never printed):

```
ARTEX_PG_DSN=postgres://postgres:***@localhost:5432/artex_audit?sslmode=disable \
  go test ./db -count=1
```

| Package | Result | Detail |
| --- | --- | --- |
| `db` | **FAIL** — 431 PASS, 0 SKIP, 4 FAIL (215 s) | All 4 failures are stale migration expectations, see 3.4 |
| `intercept` | **PASS** (72 s) | Target gate, rendered-URL gate, redirect-hop pinning, pinned dialer exercised against real DB |
| `guard` | **PASS** | |
| `llmrec` | **PASS** | |
| `evidence` | **FAIL** — 5/5 PG tests | Windows directory-fsync defect, see 3.4 |
| `agent` | **FAIL** — 4 tests | 2 Windows symlink (pre-existing), 2 stale dedup expectations |
| `server` | **FAIL** — 20 tests | Taxonomy in 3.4; one is an upgrade regression |

### 3.4 Failure taxonomy

| Class | Tests | Root cause | Introduced by upgrade? |
| --- | --- | --- | --- |
| **Upgrade regression** | `server/TestSpawnedTaskInheritsGateFromCaller` | `server/orchestration.go:316` `gateState := true` (baseline: `nil`/off) | **Yes** |
| **Stale migration assertions** | `db/TestOpenRecordsEmbeddedMigrations`, `db/TestOpenMigratesFreshDatabase`, `db/TestOpenAdoptsExistingTablesWithoutSchemaMigrations`, `db/TestEvidenceRewriteFlagMigrationAndRoundTrip` | Tests hard-code migrations 1..8 (e.g. `db/migrate_test.go:139-143`, `want versions 1 to 8`); 0009/0010 added without updating them. The 4th still tries to re-open at 0008 after the full set is embedded | Test debt from the upgrade |
| **Stale dedup expectations** | `agent/TestReportFindingStoresReasoningFields`, `agent/TestReportFindingOptionalTrafficWithoutCapture` | Both submit identical findings twice; the second is now (correctly) idempotent and returns `finding already recorded:`, while the tests require the `finding recorded: ` prefix | Test debt from the upgrade |
| **API validation vs fixture** | `server/TestSecretsNeverReturnedInClear` | Fixture POSTs an MCP server with `Transport:http` and **no URL**; the new save-time validator rejects it (`MCP url must use http or https`) | Intended validation; stale fixture |
| **Windows evidence fsync** | 5 `evidence` tests; 12 `server` tests (`TestFindingTraffic*`, `TestFindingWorkflow*`, `TestVerification*`, `TestTaskArchiveRestore*`) | `evidence/store.go:116` `os.Open(dir).Sync()`: Windows returns `Access is denied` for directory handles. Reproduced standalone: `file.Sync: <nil>`, `dir.Sync: … Access is denied`. Code untouched by the upgrade | **No** — pre-existing; invisible without PG; Linux unaffected |
| **Windows environment** | `TestExecPython`, `TestSkillRelPath`, `TestCustomCommandRenderedTargetGated`, `TestBypass_CustomScriptToolTargetNotGated`, `TestGateOffTaskIsUnchanged`, 2 symlink tests | No Python; PowerShell 5.1 rejects `&&`; path separators; symlink privilege | No |
| **Undiagnosed, untouched** | `server/TestTaskOutcomeCard` | Endpoint returns `status:"done"` where the test expects `"created"`; the handler/test are untouched by the upgrade. Not reproduced outside the PG run | Not attributable to the upgrade; needs investigation |
| **Flaky timer** | `depscan/TestScanTimeout` | Windows timer granularity | No |

**Honest status:** `go test ./...` is **not green** on either this Windows host or with a database. The feature packages added by the programme (`verification`, `secretscan`, `attackgraph`, `remediation`, `httpseq`, `cvekb`, `attackgraph`, plus the new `db` unit tests) pass; the failures are concentrated in test expectations and the Windows evidence path, with one genuine regression.

---

## 4. Security audit

### 4.1 Controls verified in code and at runtime

| Control | Evidence | Runtime result |
| --- | --- | --- |
| JWT: Bearer/cookie universal, query token **SSE only** | `server/auth.go:285-345` | `GET /api/tasks?token=…` **401**; SSE path with invalid query token **401**; unit tests cover accept-on-SSE |
| CORS allowlist, no `*`, `Vary: Origin`, `nosniff` | `server/cors.go:22,94` | Allowed preflight **204**, evil origin **403**; `X-Content-Type-Options: nosniff` present |
| Cookie CSRF (`Origin`/`Sec-Fetch-Site`) | `server/auth.go` `requireAuth` + `cors.go` `cookieMutationAllowed` | Cookie POST with evil Origin **403**; same-origin cookie POST **401** (token invalid, not CSRF-blocked) |
| Target scope / rendered-URL gate / redirect hop gate / pinned dialer | `intercept/target_dial.go`, `target_redirect.go:39/55`, `target_gate.go`, `control.go` `ControlError` | PG-backed `intercept` suite **PASS** |
| Egress governor | `egress/egress.go:404` `Do`, `:421` `Transport`; wired in `agent/webfetch.go:59`, `enrich/enrich.go:124` | Unit tests PASS |
| MCP endpoint/command policy | `server/mcp_policy.go`; agent path forces `Insecure=false`, stdio allowlist, public-only HTTP | Unit tests PASS |
| Credential encryption at rest | `db/secrets.go` registry + backfill; `db/commands.go` seal/open; list endpoints body-free | Startup log: "backfill encrypted 1 plaintext value(s)" |
| Prompt credential minimisation | `agent/tools_creds.go` overview carries `has_password`, not the password | Unit test PASS |
| Verification evidence redaction | `verification/verification.go:956` `redactHeader` | Unit test PASS |
| Tool-argument enforcement | `agent/tool_input_guard.go:27` (required/enum checks on both `[]string` and `[]any`), 4 MiB cap | Unit tests PASS |
| Budget hard cap at transport | `agent/budget_provider.go:21/46`; `server/task_llm.go:808-809`; no retry on `ErrTaskBudgetExhausted` | 7 unit tests PASS |
| Finding admission | `db/finding_traffic.go:403`; partial unique index | Dedup test PASS; runtime DB shows column + index |

### 4.2 Findings

| # | Severity | Finding | Location | Evidence | Recommendation |
| --- | --- | --- | --- | --- | --- |
| F1 | **Medium (functional)** | Spawned task created from a caller with no target scope is gated **ON**, contrary to the operator's "gate default OFF" instruction and to the API creation default | `server/orchestration.go:316` (`gateState := true`); baseline `git show HEAD:server/orchestration.go:315` used `gate *bool` = nil | PG test `TestSpawnedTaskInheritsGateFromCaller/no_scope…` → `gate = true, want false` | Set `gateState` from the caller scope only; when no scope, leave `nil` (off) like the create API |
| F2 | **Medium (SSRF-to-private)** | Agent-created MCP servers are validated public-only at save time, but the dial guard allows loopback/RFC1918, so a hostname that resolves publicly at save time and privately at dial time (DNS rebinding) reaches internal addresses | `server/mcp_policy.go:227` `mcpAddrBlocked(a, true)` inside `mcpDialContext` (`:208`) vs `:174` `validateMCPForAgent` (public only) | Code path; metadata/link-local are still blocked at dial | Persist the validated addresses (pin) at save/approval time and require dial addresses ⊆ pinned public set, or pass `allowPrivate=false` for agent-created servers at dial |
| F3 | **High on Windows only** | Every evidence bind fails with 422 (`sync …: Access is denied`) because the store fsyncs a directory handle; reproduced standalone | `evidence/store.go:116` `d.Sync()` where `d = os.Open(filepath.Dir(path))`; package untouched by upgrade | 5 `evidence` + 12 `server` PG tests fail with this exact error; standalone reproduction | Skip/ignore `ERROR_ACCESS_DENIED` from directory fsync on Windows (or fsync a file handle), then re-run the PG suite |
| F4 | **Low (doc)** | Task DTO comment says the gate is "on by default for new campaigns" while behaviour is off | `server/dto.go:66` | Code vs comment; `server/server.go:1730-1736` states off | Correct the comment |
| F5 | **Low (compat)** | `POST /api/mcp` now rejects an existing row whose `transport=http` has an empty URL; a legacy operator cannot re-save such a row (e.g. to rename it) without fixing the URL | `server/mcp_policy.go:60` `validateMCPShape`; test `TestSecretsNeverReturnedInClear` | PG run → HTTP 400 `MCP url must use http or https` | Document as a deliberate breaking validation; optionally allow unchanged invalid URLs on update |
| F6 | **Info** | Traffic capture is plaintext by design (`traffic/traffic.go:4`), including credential headers; the verification store redacts only its own evidence copies | `traffic/traffic.go` | Package comment; verification redaction at `verification.go:956` | Protect `data/` (0700, backups, disk encryption); this matches the product's capture purpose |
| F7 | **Info** | Docker image runs the server as root (needed to setuid agent children); `cap_drop: ALL` is not shipped by default | `Dockerfile` runtime stage; `docs/OPS.md:113-118` | Compose has `no-new-privileges`, setuid bits stripped, uid-drop documented | Operators may add the documented `cap_drop` once they confirm their recon tools; keep root requirement documented |
| F8 | **Info** | Verification output is LLM-authored text; the deterministic engine controls the *verdict*, not prose that may quote sensitive data. Secret scanning redacts its own findings | `verification/verification.go`, `agent/secret_scan_tool.go` | Code inspection | Optionally run the secret-scan redactor over LLM-authored report text |

No SQL injection, command injection via argv (depscan uses argv-only execution), path traversal in the new file-based features, or unsigned update paths were found in the new code.

---

## 5. Database and data preservation

- **Migrations are additive only.** `db/migrations/0009_finding_dedup.sql` adds a nullable column and a partial unique index; `0010_finding_verifications.sql` creates a new table plus two indexes. Neither drops or rewrites existing tables/columns. The only `ON DELETE` clauses are on the new table's own foreign keys.
- **Checksums work.** A fresh scratch database was migrated at startup; `schema_migrations` contained versions 1–10 in order with names and SHA-256 checksums (read directly from PostgreSQL). Migration ordering/fail-closed/rollback tests `TestMigrationsApplyNewVersionOnceInOrder`, `TestMigrationsFailClosed`, `TestFailingMigrationRollsBackAndBlocksOpen`, `TestMigrationsRefuseOutOfOrderVersion` **PASS**.
- **Schema verified in a running instance:** `findings.dedup_key` exists (`text`, nullable), index `idx_findings_dedup_key` exists, table `finding_verifications` exists.
- **Keys unchanged.** The `db/secrets.go` diff only adds registry entries and pages the backfill; key loading/derivation is untouched. Legacy plaintext values still open (compatibility path retained).
- **No user data was read or altered.** The host had **no pre-existing ARTEX database** (`select datname from pg_database where datname like 'artex%'` returned only the audit-created names). The audit used isolated `artex_audit_*` and `artex_runtime_audit` databases and dropped all eight afterwards (`0` remaining). No credentials, tokens, keys or row contents are printed in this document.

**Caveat:** migration *runtime* behaviour on the operator's real database cannot be shown here because no such database exists on this host. The migration tests that emulate older schemas currently fail for the stale-assertion reasons in §3.4; that is a test defect, not evidence of a destructive migration.

---

## 6. Git change audit

- Branch `main`, HEAD `e01c41e63c1df9ce3ef2746ebffedce8d9cfc26d` ("baseline: ARTEX working tree before upgrade program").
- `git diff --stat`: **51 files changed, 1346 insertions(+), 259 deletions(-)** (all unstaged; nothing staged, nothing committed by this audit).
- **Deleted files: none.**
- **Dependency changes: none** — `go.mod` and `go.sum` are unmodified; `web/package.json` only gained `test:polling` / `test:replay` scripts (no dependency additions).
- **Modified files (51):** `.env.example`, `Dockerfile`, `install.sh`, `docs/OPS.md`, `docs/dependency-scanning.md`, `web/src/lib/api.ts`, and in Go: `agent/{assembly,dependency_scan_tool,dependency_scan_tool_test,finding_workflow,mainagent,planner,target_gate_tools_test,toolcatalog,toolrag,tools,tools_creds,tools_insert,worker}.go`, `cmd/artex/main.go`, `db/{commands,finding_traffic,findings,schema.sql,secrets,task_archives_test,tasks}.go`, `depscan/{depscan,osv,osv_test,scanner,scanner_test}.go`, `intercept/target_extract.go`, `mcphttp/client.go`, `report/{report,report_test}.go`, `server/{assembly,auth,dto,engine,manager,mcpdiscover,orchestration,platform_tools,server,server_mgmt,side_questions,target_gate_flag_test,task_llm}.go`, `traffic/{rewrite_flow,traffic}.go`.
- **New (untracked) files, 52 entries:**
  - `agent/`: `attack_graph_tool{,_test}.go`, `budget_provider{,_test}.go`, `credential_overview_test.go`, `cve_knowledge_tool{,_test}.go`, `fix_plan_tool{,_test}.go`, `http_sequence_tool{,_test}.go`, `secret_scan_tool{,_test}.go`, `tool_input_guard{,_test}.go`, `verification_tool{,_test}.go`
  - Packages: `attackgraph/`, `cvekb/`, `httpseq/`, `remediation/`, `secretscan/`, `verification/`
  - `db/`: `attack_graph{,_test}.go`, `cve_assets.go`, `finding_dedup_test.go`, `finding_validate{,_test}.go`, `finding_verification_runs{,_test}.go`, `llm_records_secrets_test.go`, `migrations/0009_*.sql`, `migrations/0010_*.sql`
  - `depscan/`: `cvss_v4.go`, `cvss_v4_table.go`, `cvss_v4{,_oracle}_test.go`, `manifests{,_test}.go`, `licenses/`, `testdata/cvss_v4_vectors.json`
  - `intercept/control.go`, `server/{auth_query_token_test,cors{,_test},mcp_policy{,_test},target_gate_default_test}.go`, `traffic/capturetag{,_test}.go`
  - `docs/upgrade/` (13 documents, now 14 with this file)
- Purpose of new code by package: `verification` (active checks/verdicts), `secretscan` (redacted secret detection), `attackgraph` (grounded path analytics), `remediation` (deterministic fix planning), `httpseq` (stateful request sequences), `cvekb` (curated offline CVE corpus), plus the agent tools, guards, DB helpers and migrations that wire them.

---

## 7. Integration / runtime verification

Performed locally against an isolated database and loopback only. No external target was contacted; no LLM call was made (the server logged an environment provider but no agent was started).

| Check | Result |
| --- | --- |
| Binary build | **PASS** |
| Startup with PostgreSQL | **PASS** — listening on `127.0.0.1:8799`; migrations applied; secret/JWT keys generated in a temp key dir |
| `GET /api/ready` | **200** |
| `GET /api/health` | **200** `{"ok":true}` |
| `GET /api/tasks` unauthenticated | **401** |
| `GET /api/tasks?token=…` (query token off SSE) | **401** |
| Preflight from allowed dev origin | **204** |
| Preflight from `https://evil.example` | **403** |
| Cookie POST, evil Origin | **403** |
| Cookie POST, allowed Origin (invalid token) | **401** |
| `X-Content-Type-Options` | `nosniff` |
| Schema after startup | migrations 1–10; `dedup_key` + index; `finding_verifications` present |
| Dashboard (browser) | **NOT RUN** — the binary was built without the embedded UI; no browser session was used |
| Campaign create/execute, new tool calls, report download | **NOT RUN** — requires an LLM provider call and an authorized target; intentionally not performed |
| Scope/budget controls end-to-end | **NOT RUN** as a live campaign; unit + PG tests cover the deterministic pieces |

**Limits made explicit:** a green startup and API contract do not prove campaign behaviour. The LLM-driven loop, report rendering and new-tool invocation remain unproven end-to-end by this audit.

---

## 8. Performance and deployment

- **Measured on this host:** 47,925,760-byte static binary; startup to ready in roughly 4–5 s with a local PostgreSQL; default `workers=3`.
- **New external binaries/dependencies:** none added by the upgrade. OSV-Scanner remains an optional, operator-supplied binary (`ARTEX_OSV_SCANNER`), pre-existing. No new Go modules (`go.mod`/`go.sum` untouched). The secret corpus and CVE corpus ship as embedded data files.
- **Database:** PostgreSQL 16 required; migrations are additive. New objects: one nullable column + partial unique index, one table + two indexes.
- **Docker:** build **NOT VERIFIED** on this host (no Docker). The image is multi-stage (Node 22 static UI → Go 1.26 CGO-free build → Python 3.12 runtime with pinned recon tools); the runtime image is large because of those tools, which is pre-existing.
- **Minimum hardware:** not measured. The server itself is small; the dominant costs are PostgreSQL and the agent's LLM calls. A 2 vCPU / 4 GB VPS is a reasonable starting point for the application alone, but this is an estimate, not a measurement; sizes of the browser/recon toolchain suggest 4 GB+ if Playwright/bbot are used.
- **Bottlenecks observed:** evidence writes (fsync per blob, plus directory fsync — see F3), traffic capture volume (plaintext bodies), and LLM latency/budget. No profiling was performed.

---

## 9. Findings summary (priority order)

1. **F1 — spawn gate default ON** (`server/orchestration.go:316`). Blocks the "gate off unless asked" requirement; one PG test fails. Fix before production.
2. **F3 — evidence fsync on Windows** (`evidence/store.go:116`). All evidence binds fail on Windows. Pre-existing, invisible to the previous no-DB test runs. Fix or document Linux-only support.
3. **F2 — MCP dial-time private-address allowance** (`server/mcp_policy.go:227`). Residual SSRF-to-RFC1918 for agent-created servers; metadata/link-local already blocked.
4. **F5 — MCP save validation breaks legacy empty-URL rows**; intended but compatibility-visible.
5. **F4 — stale gate comment** in `server/dto.go:66`.
6. **Test debt:** 4 DB migration tests assert versions 1–8; 2 agent tests expect pre-dedup messages; `TestScanTimeout` is timer-flaky; Windows-only environment tests (Python/PowerShell/symlink/path) and `TestTaskOutcomeCard` remain red on this host.
7. **Process debt:** `docs/upgrade/TEST_RESULTS.md` records the no-database state and therefore does not mention the PG-only failures reported here; it should be annotated rather than treated as a full-suite pass.

---

## 10. Final recommendation

1. **Genuinely complete:** verification engine (probes, deterministic states, POE, evidence-linked DB rows, tool), secret intelligence (redacted detection/findings), dependency intelligence (CVSS v4, statuses, manifests), attack graph (grounded, deterministic), fix planner (retest-authoritative), stateful HTTP (capture-tag evidence), CVE knowledge, budget/tool-input safeguards, finding dedup, SSE-only query tokens, CORS/CSRF, credential/LLM-body encryption, install hardening (except optional capability drop).
2. **Partially implemented:** target-gate default (API correct, spawn path wrong); MCP policy (public-only at save, private allowed at dial); container hardening (no `cap_drop: ALL` by default).
3. **Critical bugs remaining:** **F1** (spawn gate regression) must be fixed; **F3** (Windows evidence fsync) must be fixed or Windows declared unsupported; **F2** is a Medium residual to resolve before exposing agent-created MCP servers.
4. **Readiness for controlled authorized pentesting:** **Conditional NO-GO.** The Linux/Docker-targeted build starts, authenticates and enforces scope/gate controls correctly in unit/PG tests, so a controlled lab pilot is defensible **after F1 is fixed, the stale migration/dedup tests are updated, and a full Linux/Docker smoke test (build, migrations, one campaign against a local target, evidence bind, report) passes**. It is not ready for production or for untrusted multi-operator use.
5. **Next development phase:** close F1–F3 and the test debt first (no new features), then run the end-to-end Docker smoke test; only then continue feature work (e.g. broadening the CVE corpus and probe coverage).
6. **Exact tasks before production:**
   - Change `server/orchestration.go` spawn gate to `nil`/caller-derived (F1) and keep `server/target_gate_flag_test.go` green with PG.
   - Fix `evidence/store.go` directory fsync for Windows (or return a clear unsupported-platform error) and re-run `evidence` + `server` PG suites (F3).
   - Pin/verify MCP dial addresses against save-time validated public IPs, or disallow private at dial (F2).
   - Update `db/migrate_test.go` expectations to 1–10 and the 0008 replay fixture; update the two agent dedup tests and `TestSecretsNeverReturnedInClear`; correct `server/dto.go:66`.
   - Investigate `TestTaskOutcomeCard` (`status` mismatch) on a fresh PG database.
   - Run the full suite in the deployment target (Linux + Docker + PostgreSQL) including `-race`, and record the output in `TEST_RESULTS.md` (replacing the no-DB claims).
   - Enforce `data/` permissions and backup encryption in operations docs.
