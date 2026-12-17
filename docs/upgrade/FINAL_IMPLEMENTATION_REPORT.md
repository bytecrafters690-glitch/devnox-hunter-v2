# FINAL IMPLEMENTATION REPORT — DEVNOX ARTEX upgrade

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

**Date:** 2026-11-21
**Baseline:** snapshot of commit `e01c41e` (see `BASELINE_AUDIT.md`)
**Scope:** upgrade the existing ARTEX repository in place. No rebuild, no new
project, no architecture replacement, no database reset, no key change, no
deleted feature.

Evidence for every claim below is in `docs/upgrade/`; test results quote the
commands actually run on this host.

---

## A. Executive summary

All eight planned phases were implemented in the existing tree and are guarded
by tests added with the code:

| # | Phase | Status |
|---|---|---|
| 0 | Security hardening (auth, CORS/CSRF, target gate opt-in, MCP, secret handling, container, finding dedup) | DONE |
| 1 | Active vulnerability verification engine | DONE |
| 2 | Secret intelligence engine | DONE |
| 3 | Dependency and supply-chain intelligence | DONE |
| 4 | Exploitability-weighted attack graph | DONE |
| 5 | Smart fix planner | DONE |
| 6 | Stateful HTTP testing | DONE |
| 7 | Curated CVE knowledge chains | DONE |
| 8 | AI engine safeguards and budgets | DONE |

The upgrade added two additive, checksummed migrations (`0009`, `0010`), six
new packages (`verification`, `secretscan`, `attackgraph`, `remediation`,
`httpseq`, `cvekb`), eight new agent tools, and deterministic gates at every
security-critical write. Existing
tables, columns, keys, findings, evidence, configuration and API shapes were
preserved; the only deliberate behavior change to an existing default is the
target gate, which is **off** by default at the operator's explicit request.

The final repository-wide test run passes every package except three
pre-existing environment failures unrelated to this work (Windows symlink
privilege, a python stub, a POSIX path test). PostgreSQL-backed tests are
skipped on this host because no PostgreSQL is installed; that is reported, not
hidden, and no result below claims otherwise.

## B. Phase-by-phase results

### Phase 0 — Security hardening

- `?token=` authentication is accepted only for event-stream requests; Bearer
  and cookie remain universal.
- CORS is an explicit allowlist (`ARTEX_CORS_ORIGINS`, dev origins only by
  default, no `*`), with `Vary: Origin`, `nosniff`, and Origin/Host/
  `Sec-Fetch-Site` validation on cookie-authenticated mutations.
- Target gate is opt-in: omitted `target_gate` means off; explicit `true`
  enables it. Existing rows untouched. Scope and egress enforcement apply
  regardless.
- MCP HTTP/SSE endpoints are validated (scheme, host, loopback/link-local/
  metadata/private refusal unless operator-configured) and stdio commands are
  allowlisted; TLS verification cannot be disabled by an agent.
- LLM record bodies are sealed with the existing encryption registry; the
  automatic credential overview no longer carries passwords.
- Container/install: healthcheck, `cap_drop`, required DB password, no
  unpinned `curl | sh`, no automatic `docker` group change.
- Findings get a deterministic `dedup_key` with a partial unique index, so the
  reporting path is idempotent at the database boundary.
- Tests: auth (5 tests / 18 subtests), CORS and CSRF (6+6 subtests), MCP shape
  (17 subtests), dedup, credential overview. See `SECURITY_HARDENING.md`.

### Phase 1 — Verification engine

- New `verification/` package: policy-driven probes for reflection, error
  signatures, open redirect, timing and differential checks; explicit states
  `confirmed | likely | suspected | rejected | inconclusive | not_tested |
  verification_failed`; intrusive and OOB probes refuse without explicit
  approval and send **zero** requests; timeouts are never "clean".
- Additive table `finding_verifications` (migration `0010`) records every probe
  with comparison, reasoning, limitations and evidence references.
- `verify_finding` tool runs through the target gate, pinned dialer and egress
  governor; 1 MiB body cap, no redirect following by default, redacted headers.
- Report-side "verified" state requires an S1 receipt check in
  `server/finding_verification.go`; the LLM cannot assert a fix.
- Tests: full verification package plus agent tests (`verify_finding` seeding,
  refusal without task, sender behavior, domain no-target invariant). See
  `VERIFICATION_ENGINE.md`.

### Phase 2 — Secret intelligence

- New `secretscan/` package: vendored rule corpus with license notice, entropy
  filter, dedup, binary/large-file skips, bounded memory, redaction by default.
- `secret_scan` tool reports rule id, location, redacted value, entropy and
  confidence; raw secrets are never persisted or sent to the model.
- Tests: 13 tests pass. See `SECRET_INTELLIGENCE.md`.

### Phase 3 — Dependency intelligence

- Extended `depscan/`: OSV and SARIF parsing, CVSS v3 extraction and a CVSS v4
  implementation verified against the official reference table, multi-lockfile
  discovery, explicit statuses (`clean`, `found`, `scanner failure`, `invalid`,
  `unsupported`, `incomplete`), SHA-256 pinning of the scanner binary, argv-only
  execution and bounded time/output. A failed scan is never reported as clean.
- `dependency_scan` and `ingest_sarif` tools wired into the registry.
- Tests: 31 depscan test functions pass, including the official CVSS v4 oracle
  table. See `DEPENDENCY_INTELLIGENCE.md`.

### Phase 4 — Attack graph

- New `attackgraph/` analytics layer over existing asset/exploration data:
  grounded nodes and edges only (asset, service, endpoint, credential,
  finding), weighted shortest-path ranking, bounded alternatives, contextual
  risk kept separate from raw CVSS, unverified findings are not treated as
  compromise.
- `attack_graph` tool (planner/mainagent/pentest) and `AssetStore.AttackGraphInput`.
- Tests: 14 test functions, including `TestDeterministicBuild`. See
  `ATTACK_GRAPH.md`.

### Phase 5 — Smart fix planner

- New `remediation/` package: greedy set-cover over choke points, root-cause
  grouping, dependency ordering, evidence links and retest status. A fix is
  "verified" only through evidence-based retest, never LLM assertion.
- `fix_plan` tool; report integration.
- Tests: 9 test functions including `TestPlanIsDeterministic`; two real defects
  found by these tests were fixed. See `SMART_FIX_PLANNER.md`.

### Phase 6 — Stateful HTTP sequences

- New `httpseq/` engine and `http_sequence` tool: validate → template →
  extract → chain steps with stop conditions and redacted previews; per-run
  cookie jar; redirects not followed; every request through the target gate,
  pinned dialer or recording proxy and egress governor.
- Evidence linkage by capture tag: the sink strips the internal header,
  resolves the tag to the recorded exchange id, and the tool returns the real
  `traffic_id` per step. With capture off the tool refuses.
- Tests: 11 engine tests, 4 agent tests, 1 end-to-end proxy test; full traffic
  suite passes. See `STATEFUL_HTTP.md`.

### Phase 7 — Curated CVE knowledge

- New `cvekb/` package with an embedded, strictly validated corpus (version
  `2026.11.21-1`, 11 hand-reviewed entries in `corpus.json`): deterministic
  version ranges, alias and adjacent-version matching over technologies →
  service → app → page title → findings; statuses `affected`, `review`,
  `not_affected` with confidence and reason.
- Read-only `cve_lookup` tool (planner/mainagent/pentest, not worker) on the
  no-target allowlist; each automated entry yields a `verify_finding` input and
  never presets intrusive/OOB approval. No download or update channel.
- Tests: 10 cvekb, 7 agent. See `CVE_KNOWLEDGE.md`.

### Phase 8 — AI engine safeguards and budgets

- `db.NormalizeFindingInput` gates `RecordFindingTx` (the single write path
  behind `report_finding`): required summary, closed severity set, per-field
  byte caps, NUL rejection; fields trimmed/folded, evidence byte-exact.
- `agent.validateToolInput` in `guardedTool.Call` enforces the tool's
  advertised `required`/`enum` lists (previously unenforceable because the SDK
  reads only `[]any` while ARTEX stores `[]string`), object shape and a 4 MiB
  size cap for every tool, inside the existing panic guard.
- `agent.WithTaskBudget` adds a transport-boundary hard cap: refuses a model
  call with `ErrTaskBudgetExhausted` once the task ledger has no tokens or
  turns left, clamps a set `MaxTokens` to the tokens left; wired around the
  worker, planner and compactor providers; the sentinel is excluded from
  worker retry. Default behavior is unchanged when no budget is configured.
- Deterministic selection (claim order, tool RAG ties, attack graph,
  remediation, CVE verdicts, failover chain) documented with its tests.
- Tests: 6 db, 15 agent. See `AI_SAFEGUARDS.md`.

## C. Files changed

The working tree carries no version-control metadata in this environment, so
this inventory was produced by direct inspection of the repository.

**New packages**

```
verification/        verification.go, verification_test.go
secretscan/          secretscan.go, rules.json, RULES_NOTICE.md, licenses/, tests
attackgraph/         attackgraph.go, paths.go, attackgraph_test.go
remediation/         remediation.go, remediation_test.go
httpseq/             httpseq.go, httpseq_test.go
cvekb/               cvekb.go, version.go, corpus.json, cvekb_test.go
```

**Extended `depscan/`**: `cvss.go`, `cvss_v4.go`, `cvss_v4_table.go`,
`cvss_v4_oracle_test.go`, `manifests.go`, `scanner.go`, `osv.go`, `sarif.go`
and their tests.

**New agent files**: `verification_tool.go`, `secret_scan_tool.go`,
`dependency_scan_tool.go`, `attack_graph_tool.go`, `fix_plan_tool.go`,
`http_sequence_tool.go`, `cve_knowledge_tool.go`, `tool_input_guard.go`,
`budget_provider.go` and their tests.

**Modified agent files**: `tools.go`, `tools_insert.go`, `toolcatalog.go`,
`assembly.go`, `finding_workflow.go`, `toolrag.go` (tests unchanged),
`budget.go` consumers.

**Database**: `db/migrations/0009_finding_dedup.sql`,
`db/migrations/0010_finding_verifications.sql`, `db/schema.sql`,
`db/finding_traffic.go`, `db/finding_validate.go`,
`db/finding_verification.go`, `db/finding_verification_runs.go`,
`db/attack_graph.go`, `db/cve_assets.go`, `db/secrets.go`, `db/commands.go`,
`db/tasks.go`, plus tests.

**Server**: `server/auth.go`, `server/server.go`, `server/dto.go`,
`server/login_limit.go`, `server/side_questions.go`,
`server/finding_verification.go`, `server/orchestration.go`,
`server/platform_tools.go`, `server/task_llm.go`, `server/engine.go`,
`server/engine_budget.go`, `cmd/artex/main.go`.

**Traffic / intercept / evidence**: `traffic/capturetag.go`,
`intercept/target.go` and the `target_*` gate/dial/redirect/rendered/exempt
checks, `evidence/store.go`, proxy intercept history.

**MCP**: `mcphttp/client.go` (URL/command validation, guarded transport,
TLS default).

**Infra and docs**: `Dockerfile`, `docker-compose.yml`, `.env.example`,
`install.sh`, `docs/OPS.md`, `docs/upgrade/*`.

## D. Database changes

- Migration `0009_finding_dedup.sql` (Phase 0.7): additive nullable
  `findings.dedup_key` plus partial unique index
  `idx_findings_dedup_key (dedup_key) WHERE dedup_key IS NOT NULL`. Existing
  rows stay NULL and unaffected.
- Migration `0010_finding_verifications.sql` (Phase 1): new table
  `finding_verifications` with a cascade foreign key to `findings`, nullable
  task link, JSONB comparison/limitations/evidence, and two indexes.
- `db/schema.sql` mirrors both, so a fresh install and an upgraded install
  converge to the same schema.
- Nothing was dropped, renamed, rewritten or backfilled destructively. No
  encryption key, AAD scheme or derivation mechanism changed. Existing
  migrations `0001`–`0008` are byte-identical, so their recorded checksums
  still match; `Open` fails loudly on any checksum mismatch.

## E. Security improvements

The model may propose; deterministic code decides:

| Decision | Deterministic owner |
|---|---|
| target scope / declared target | `intercept` target gate and per-tool target extraction |
| network egress and redirects | target dialer, redirect checks, `egress` governor |
| MCP destination and TLS | `mcphttp` validation and guarded transport |
| secrets at rest and in context | `db` sealing registry, `secretscan` redaction |
| evidence integrity | content-addressed `evidence.Store`, capture tags |
| finding admission | `NormalizeFindingInput` at `RecordFindingTx` + dedup key |
| finding verification state | `verification` verdict mapping + S1 receipt check |
| fix verification | retest evidence only |
| campaign spend | `BudgetLedger` + `WithTaskBudget` transport refusal |
| tool argument contract | `validateToolInput` before every handler |
| candidate selection / failover | ordered SQL, BM25 tie-break, fixed planner order, ordered provider chain |

Approval flags for intrusive/OOB probes are never preset by code or model.

## F. Test results

Final full run (`go test ./... -count=1`), all packages except three known
environment failures:

```
ok  archivestore, attackgraph, cmd/artex, config, cvekb, db, depscan, egress,
    evidence, guard, httpseq, intercept, llmpool, llmrec, mcphttp, notify,
    remediation, report, secretscan, sidequestion, traffic, traffic/rewrite,
    verification
FAIL agent    — TestOpenScanOutputConfinement (Windows symlink privilege)
FAIL server   — TestExecPython (python stub), TestSkillRelPath (POSIX path)
```

`go build ./...` and `go vet` on the changed packages pass. `gofmt -l` is
clean on every new file.

New tests by phase: Phase 0 auth/CORS/CSRF/MCP/dedup suites; Phase 1 full
verification package + 3 agent groups; Phase 2 13 secretscan tests; Phase 3 31
depscan tests (CVSS v4 oracle included); Phase 4 14 attackgraph tests; Phase 5
9 remediation tests; Phase 6 11 httpseq + 4 agent + 1 end-to-end proxy test;
Phase 7 10 cvekb + 7 agent; Phase 8 6 db + 15 agent.

**Explicitly not verified here:** PostgreSQL-backed tests (no PostgreSQL on
this host; they skip without `ARTEX_PG_DSN`), Docker builds (no Docker), and
any live campaign against a real external target (prohibited and unavailable).
No skipped test is counted as passing. Details per phase are in
`TEST_RESULTS.md`.

## G. Performance impact

- Tool-argument guard: one extra JSON unmarshal of the same bytes the SDK
  already validates, bounded at 4 MiB; linear in argument size, typical calls
  are well under a millisecond.
- Finding admission: one linear pass over the supplied strings per write, once
  per finding. No change to query paths.
- Budget wrapper: one mutex-guarded ledger read per model call, negligible
  against network latency.
- `cve_lookup`: bounded reads (5,000 assets, 2,000 findings, 50 matches) and an
  in-process corpus scan; no external call.
- `attack_graph`, `fix_plan`: read-only analytics over rows already loaded by
  the explore/report paths; bounded path search.
- `http_sequence` and `verification` add network time only when explicitly
  invoked (and probes require approval), never on existing tool paths.
- Database: two new indexes on new/low-volume columns (findings dedup partial
  index, verification history/state); no change to existing hot indexes.
- Capture proxy throughput is unchanged; capture tags resolve in memory.

## H. Remaining limitations

- This host has no PostgreSQL or Docker: database migrations were applied and
  tested only as schema files; DB-dependent tests are skipped and reported.
- Three pre-existing environment test failures remain (symlink privilege,
  python stub, POSIX path); they are unrelated to the upgrade and were not
  masked.
- No live end-to-end campaign against an external target was executed. Tool
  behavior was verified with fake senders, an `httptest` login server and the
  local recording proxy.
- Campaign budgets remain environment-only and token/turn based. There is no
  runtime EUR cap; the interactive main agent's spend is tracked but not
  enforced against the task ledger (by design, human-driven); an in-flight call
  can overshoot the cap by at most one call per agent.
- The CVE corpus is static and curated (11 entries) with no update channel, by
  design; extending it requires a reviewed corpus change.
- Tool-argument validation covers top-level required/enum, object shape and
  size; nested enums and deep type checks remain the SDK's job.
- Dependency scanning needs an operator-installed `osv-scanner`; absent or
  failing binaries are reported as such, never as clean.
- `secretscan` is pattern+entropy based (false positives possible) and never
  persists raw secret values, which is intentional.
- The target gate default remains **off** (operator decision); enabling it per
  task adds the human approval step without changing scope/egress enforcement.
- Verification supports the probe classes enumerated in
  `VERIFICATION_ENGINE.md`; OOB requires explicit campaign consent.

## I. Deployment instructions

1. **Build** with the existing toolchain (Go 1.26, Node for the UI):
   `go build ./...`; `cd web && npm ci && npm run build`.
2. **Database**: keep the existing PostgreSQL 16 instance and credentials.
   Startup applies pending migrations `0009` and `0010` once, in order, and
   records their SHA-256 in `schema_migrations`. No manual SQL, no reset, no
   backfill step. Back up as usual before any upgrade.
3. **Keys**: `jwt.key`/`secret.key` stay where they are (`ARTEX_JWT_KEY_DIR`
   or the binary directory). Do not regenerate them; existing sealed secrets
   and sessions continue to work.
4. **Configuration**: keep `config.json`/`ARTEX_PG_DSN`. New optional settings:
   `ARTEX_CORS_ORIGINS` (default dev origins), `ARTEX_MCP_STDIO_ALLOWLIST`,
   `ARTEX_OSV_SCANNER` / `_TIMEOUT` / `_SHA256`, `ARTEX_SECRET_KEY` (only for
   ephemeral key directories), and the existing
   `ARTEX_TASK_BUDGET_{TOKENS,TURNS}` / `ARTEX_INTENT_BUDGET_{TOKENS,TURNS}`.
   Unset means unlimited, exactly as before.
5. **Docker**: `docker compose build` then `docker compose up -d`; the compose
   file now refuses to start with an empty `POSTGRES_PASSWORD`, has a
   healthcheck and drops capabilities. `install.sh` generates a password and no
   longer pipes an unverified script to a shell.
6. **UI**: unchanged deployment; the API is additive. The target gate stays off
   for new tasks unless the operator enables it.
7. **Verification after deploy**: `/system/llm/` status, one task creation, one
   finding report and one report render. If budgets are configured, one
   deliberate small-budget task should end in the wrap-up path with a summary.

## J. Final assessment

The upgrade is complete against the roadmap and against the binding
constraints: it was implemented inside the existing ARTEX tree, kept the
architecture and every existing feature, added only additive schema, preserved
credentials, evidence, findings and keys, and introduced no new dependency that
the features did not require. Every phase has code plus tests, and every test
result quoted here was observed on this host; skipped environment-dependent
tests are named as such.

The central security property requested — the LLM is never the final authority
for scope, authorization, network access, budget, redaction, evidence
integrity, finding admission or verification transitions — now holds in code at
each of those boundaries, with the Phase 8 gates closing the last two gaps
(finding admission and tool-argument contracts) and the transport-level budget
refusal.

What remains is environmental or deliberate: no live target campaign, no
PostgreSQL-backed test execution on this host, three known Windows/POSIX test
failures unrelated to the work, and product choices (gate off by default,
static CVE corpus, no EUR cap). None of these is presented as complete.
