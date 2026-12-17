# IMPLEMENTATION_PLAN — ARTEX upgrade program

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

**Baseline:** commit `e01c41e` (see `BASELINE_AUDIT.md`)
**Rule:** phases execute in order; a later phase does not start while an earlier phase has an unresolved critical regression.
**Non-negotiables:** no destructive migrations, no key changes, no data reset, no architecture replacement, no unverified claims.

---

## Phase 0 — Security hardening (priority: critical)

### 0.1 Query-token authentication

- **Reuse:** `server/auth.go` `extractToken` / `requireAuth`; existing SSE handlers.
- **Change:** `?token=` is accepted only when the request is an event-stream request (`Accept: text/event-stream`) or a known SSE path. Bearer and cookie remain universal. SSE handlers must use the same scoped extractor.
- **Files:** `server/auth.go`, SSE handlers in `server/server.go` and `server/side_questions.go`, `web/src/lib/api.ts` comment.
- **API impact:** non-SSE clients that authenticated by query string must switch to Bearer or cookie. Documented as a breaking change with a migration note; no server-side data change.
- **Tests:** table tests for Bearer, cookie, query on normal route (rejected), query on SSE (accepted), Accept header and path fallback.
- **Acceptance:** ordinary API routes never read `?token=`; EventSource with query token still works.

### 0.2 CORS and CSRF

- **Reuse:** `server/server.go` `cors`; `clientIP` from `server/login_limit.go`.
- **Change:** configurable allowlist (`ARTEX_CORS_ORIGINS`, default `http://localhost:5173,http://127.0.0.1:5173`); echo only allowed origins; `Vary: Origin`; allow `Authorization` header; no `*`. Add `X-Content-Type-Options: nosniff`. Add Origin/Host and `Sec-Fetch-Site` validation on cookie-authenticated mutating requests.
- **Files:** `server/server.go`, `server/auth.go`, `cmd/artex/main.go` (wiring), `.env.example`, `web/src/lib/api.ts` comment.
- **API impact:** cross-origin callers outside the allowlist lose CORS read access; same-origin UI unaffected; dev origins preserved.
- **Tests:** allowed/denied origin, preflight, same-origin POST allowed, cross-site cookie POST rejected, Bearer POST without Origin allowed.
- **Acceptance:** no wildcard origin; CSRF attempts from other origins fail; dev SSE still works.

### 0.3 Target gate default

- **Reuse:** `tasks.target_gate`, `guard`, `intercept.TargetScope`.
- **Change:** the target gate is **opt-in**: omitted `target_gate` means **off**, explicit `true` enables it. (The initial on-by-default behaviour was reverted at the operator's request.) Existing rows are unchanged. Update DTO/API comments and UI hint text.
- **Files:** `db/tasks.go`, `server/server.go`, `server/dto.go`, possibly `web/src` task form copy.
- **DB impact:** none (column already exists). No backfill of existing tasks.
- **Security:** scope and egress enforcement apply regardless of the gate; the gate adds the human-approval step and is opt-in per task.
- **Tests:** creation with nil → nil (off), with false → false, with true → true; existing task rows unaffected.
- **Acceptance:** new tasks have the gate off unless the operator enables it; an explicit `true` is honoured.

### 0.4 MCP security

- **Reuse:** `mcphttp`, `server/platform_tools.go`, `intercept` persistence ask.
- **Change:** validate transport, URL scheme/host, and stdio command; block loopback/link-local/metadata/private destinations at dial time unless explicitly allow-listed; enforce TLS verification by default (an `insecure` opt-in requires an explicit server setting); route MCP HTTP through the guarded transport.
- **Files:** `mcphttp/client.go`, new `mcphttp/guard.go`, `server/platform_tools.go`, `db/config.go`/settings plumbing.
- **DB impact:** none.
- **Tests:** URL validation matrix; dial guard (127.0.0.1, 169.254.169.254, RFC1918, public); insecure flag default; command validation.
- **Acceptance:** an agent cannot register an unrestricted internal URL or skip TLS verification without an explicit, auditable opt-in.

### 0.5 Credential and LLM data protection

- **Reuse:** `db/secrets.go` sealing, startup backfill; `agent/tools_creds.go`; `db/commands.go`.
- **Change:** add `llm_records.request_body`, `response_body`, `raw_request`, `raw_response` to the encrypted registry and seal/open them in `InsertLLMRecord`/`GetLLMRecord`; keep list endpoints body-free. Stop injecting passwords into the automatic credential overview (expose `has_password`, keep explicit retrieval through the existing credential tool).
- **Files:** `db/secrets.go`, `db/commands.go`, `agent/tools_creds.go`.
- **DB impact:** no schema change; existing plaintext rows are backfilled at startup under the existing advisory lock. Compatibility: `openSecret` passes through unsealed legacy values.
- **Tests:** seal/open round trip; plaintext read compatibility; overview contains no password; explicit tool still returns it.
- **Acceptance:** new LLM bodies are ciphertext; legacy rows are encrypted on startup; the automatic prompt no longer carries passwords.

### 0.6 Container and install

- **Reuse:** `Dockerfile`, `docker-compose.yml`, `.env.example`, `install.sh`.
- **Change:** add `HEALTHCHECK`; add `cap_drop: ALL` with the minimum capabilities required by the existing uid-drop design; require a non-empty DB password in `.env.example`; remove the unverified `curl | sh` path and the automatic `docker` group change; document why the server process remains root (it must setuid children) and list the mitigations.
- **Files:** `Dockerfile`, `docker-compose.yml`, `.env.example`, `install.sh`, `docs/OPS.md`.
- **Compatibility:** no application-code change; `read_only` is evaluated and documented as incompatible with browser caches and executor HOME.
- **Acceptance:** `docker compose config` would fail on an empty password; healthcheck present; install no longer pipes an unverified script to a shell.

### 0.7 Finding admission

- **Reuse:** `db/finding_traffic.go`, `agent/finding_workflow.go`, existing quality columns.
- **Change:** add nullable `findings.dedup_key`, backfill NULL, create a partial unique index `(task_id, dedup_key) WHERE dedup_key IS NOT NULL`; compute a stable key in the recorder input and return the existing finding instead of inserting a duplicate.
- **Files:** `db/schema.sql`, new `db/migrations/0009_finding_dedup.sql`, `db/finding_traffic.go`, `agent/finding_workflow.go`.
- **DB impact:** additive column + partial unique index only; existing rows untouched; no rewrite of historical findings.
- **Tests:** duplicate admission returns the same id; distinct keys create distinct rows; existing NULL-key rows unaffected.
- **Acceptance:** repeated identical findings are idempotent at the database boundary, not only by prompt instruction.

### Phase 0 exit criteria

Existing behaviour preserved; all changed paths have unit tests; `go build ./...` and `go vet ./...` pass; DB tests skipped for lack of DSN and explicitly reported; security and test documents written.

---

## Phase 1 — Active vulnerability verification engine (priority: critical)

- **Reuse:** evidence store, finding recorder, target gate, egress, traffic capture, budgets.
- **New package:** `verification/` (confirmed naming after inspecting existing conventions).
- **Design:** policy-driven probes; baseline/test request pairs; differential, timing and OOB checks; explicit states `confirmed | likely | suspected | rejected | inconclusive | not_tested | verification_failed`; every attempt stores method, request/response evidence, comparison, timing, reasoning and limitations.
- **DB:** additive verification-run table linked to `findings` and evidence; no change to existing finding semantics.
- **Security:** scope gate required; rate limits; cancellation; explicit approval for intrusive probes; OOB callbacks only with campaign consent.
- **Tests:** per-class probe classification, comparison logic, timeout-is-not-clean, evidence linkage, scope refusal.
- **Acceptance:** a tool can submit a finding for verification and receive a structured, evidence-backed verdict.

## Phase 2 — Secret intelligence engine (priority: critical)

- **Reuse:** tool registry, finding recorder, evidence, egress, budgets.
- **New package:** `secretscan/` with a vendored rule corpus, entropy filter, dedup, binary/large-file skips, bounded memory, redaction by default.
- **License:** verify Apache-2.0 and preserve NOTICE/attribution before importing any Poltergeist rules; record upstream commit. Do not copy unrelated code.
- **Integration:** `secret_scan` tool; findings reference rule id, location, redacted value, entropy, confidence, evidence.
- **Security:** never persist raw secrets; mask in logs/reports/LLM context; AI classification disabled by default and consent-gated.
- **Acceptance:** detection, classification, redaction and reporting work without exposing secret values.

## Phase 3 — Dependency and supply-chain intelligence (priority: high)

- **Reuse:** `depscan/` only; do not add a second scanner.
- **Change:** verify/extend OSV JSON and SARIF parsing, CVSS v3/v4 extraction, multi-lockfile discovery, distinct statuses (clean / found / scanner failure / invalid / unsupported / incomplete), integrity pinning, argv-only execution, bounded time/output.
- **DB:** none expected; status vocabulary may extend existing `vulnclass`/evidence metadata additively.
- **Acceptance:** a failed or truncated scan is never reported as clean; multiple manifests are discovered.

## Phase 4 — Exploitability-weighted attack graph (priority: high)

- **Reuse:** asset graph and exploration graph (both preserved), findings, evidence, anchors.
- **New package:** `attackgraph/` as an analytics layer only; no new source of truth.
- **Design:** grounded edges (asset ↔ service ↔ endpoint ↔ credential ↔ finding); Dijkstra-style weighted paths; bounded alternatives; confidence; impact ranking; raw CVSS kept separate from contextual risk.
- **Tests:** path scoring, weighting assumptions, no-edge-from-speculation, unverified ≠ compromise.
- **Acceptance:** the system explains which verified findings create the most important attack paths.

## Phase 5 — Smart fix planner (priority: high)

- **Reuse:** findings, attack graph, retests, report.
- **New package:** `remediation/`; greedy set-cover for choke points; root-cause grouping; dependency ordering; evidence links; retest status.
- **Rule:** a fix is verified only by evidence-based retesting, never by LLM assertion.
- **Acceptance:** the report answers what to fix first, why, which paths it closes, evidence, and whether the fix was verified.

## Phase 6 — Stateful HTTP testing (priority: high) — DONE

- **Reuse:** recording proxy, replay, WebFetch, sessions, evidence.
- **Change:** extract response values (tokens, IDs), bind them into later requests, execute authorized multi-step sequences with dependencies, preserve the complete evidence chain, respect scope/egress/budgets.
- **Constraint:** no second proxy or session system.
- **Acceptance:** request A → token → request B → id → request C works with full evidence linkage.
- **Implemented:** `httpseq/` engine (validate, template, extract, stop conditions, redacted preview) and the `http_sequence` tool; per-run cookie jar; redirects not followed; every request through the target gate, pinned dialer or recording proxy and the egress governor. Evidence linkage is a capture-tag correlation: the sink strips the internal header, resolves the tag to the exchange id it recorded, and the tool returns that real `traffic_id` per step; with capture off the tool refuses. No schema change. Tests: 11 engine tests, 4 agent tests, 1 end-to-end proxy test; full traffic suite passes. See `STATEFUL_HTTP.md`.

## Phase 7 — Curated CVE knowledge chains (priority: medium) — DONE

- **Reuse:** verification engine, findings, evidence.
- **New data format:** reviewed knowledge entries (CVE, product, versions, fingerprint, safe verification procedure, permissions, evidence, confidence, remediation, sources).
- **Constraints:** non-destructive, scope-controlled; no downloaded PoCs; no unsigned updates.
- **Acceptance:** knowledge entries drive verification without executing untrusted code.
- **Implemented:** `cvekb/` (embedded, strictly validated corpus of 11 hand-reviewed entries; deterministic version ranges and alias matching over technologies → service → app → page title → findings; statuses affected/review/not_affected with confidence and reason), the read-only `cve_lookup` tool (planner/mainagent/pentest, not worker) and `AssetStore.CVEMatchInput` (bounded, fingerprint/finding columns only). Each automated entry yields a `verify_finding` input with `requires_approval` for intrusive/OOB probes and never presets the approval flags; manual-only entries carry version guidance but no payload. No schema change, no runtime update channel. Tests: 10 cvekb, 7 agent; see `CVE_KNOWLEDGE.md`.

## Phase 8 — AI engine improvements (priority: medium) — DONE

- **Reuse:** `llmpool`, prompts, budgets, guard.
- **Change:** hard campaign spend limits; structured finding validation; model output validation; deterministic candidate selection; evaluation/regression tests; keep deterministic authority for scope, authorization, network, budgets, redaction, evidence integrity, admission and verification transitions.
- **Acceptance:** the LLM cannot finalize a security-critical state that deterministic code rejects.
- **Implemented:** `db.NormalizeFindingInput` gates `RecordFindingTx` (the single write choke point behind `report_finding`): required summary, closed severity set, per-field byte caps, NUL rejection, trimmed/folded fields. `agent.validateToolInput` runs in `guardedTool.Call` for every tool and enforces the advertised `required`/`enum` lists (which the SDK could not read because ARTEX builds them as `[]string`), root-object shape and a 4 MiB size cap. `agent.WithTaskBudget` adds a transport-boundary hard cap: it refuses a call with `ErrTaskBudgetExhausted` when the task ledger has no tokens/turns left and clamps a set `MaxTokens` to the remaining tokens; wired around the worker, planner and compactor providers, with the sentinel excluded from worker retry. Default behavior is unchanged (nil ledger or unlimited task passes through). Deterministic selection (intent claim order, tool RAG ties, attack graph, remediation, CVE verdicts, failover chain) was already in place and is cited with its tests. No schema change. Tests: 6 db, 15 agent; full repository run shows only the three pre-existing environment failures. See `AI_SAFEGUARDS.md`.

---

## Cross-phase engineering rules

1. Every new tool is registered in `agent/toolcatalog.go` and permission-controlled through the guard.
2. Every new table is additive, nullable/defaulted, and linked to existing task/asset/exploration/evidence identities.
3. Every new network path goes through the target gate and egress governor.
4. Every new evidence artifact uses `evidence.Store` and SHA-256 content addressing.
5. No phase modifies an applied migration; new migrations are numbered and checksummed.
6. No phase changes encryption keys or AAD schemes for existing columns.
7. Tests are added with the code; skipped tests are reported as skipped.
8. Documentation states actual status, including partial and unimplemented items.
