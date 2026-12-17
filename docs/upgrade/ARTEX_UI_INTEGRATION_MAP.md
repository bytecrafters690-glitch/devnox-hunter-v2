# DEVNOX HUNTER backend → frontend integration map

Date: 2026-11-21
Scope: the capabilities delivered in Phases 1–8, mapped to the existing Next.js dashboard.
This map was written before any UI or endpoint was added; the final report records what shipped.

## 1. Existing frontend architecture

| Item | Discovery |
| --- | --- |
| Framework | Next.js 16 App Router, React 19, TypeScript 5.9, static export supported |
| Styling | Tailwind v4 + shadcn/radix primitives in `web/src/components/ui` |
| Navigation | `web/src/navigation/sidebar/sidebar-items.ts`, groups "Functions" and "System"; labels via `t()` |
| API client | `web/src/lib/api.ts` — `http<T>()` fetch of `/api*`, Bearer token from `localStorage.artex_token`, 401 clears the token and redirects to `/login`; typed helpers `get/post/put/patch/del` |
| Types | `web/src/lib/types.ts` (domain DTOs) |
| i18n | `web/src/i18n/index.ts`; English key fallback, Turkish dictionary |
| Existing data UI | findings list/detail, task detail tabs (overview, exploration graph, findings, retests, report), traffic, tool executions, LLM records, dashboard usage charts |
| Charts/graphs | recharts, `@xyflow/react` (`exploration-graph.tsx`), `@antv/g6` installed |
| Auth | existing JWT middleware on every `/api/*` route; no new auth mechanism needed |

## 2. Backend capabilities and where the data already lives

| Capability | Backend implementation | Persisted/extractable data | Existing HTTP API |
| --- | --- | --- | --- |
| Verification engine | `verification/`, `agent/verify_finding`, `db/finding_verification_runs.go` | `finding_verifications` rows: state, probe, POE, comparison, reasoning, limitations, evidence, error, requests, created_at; finding-level `verification_status`, `poe_level`, note, counterevidence, confidence rationale | finding fields only through `/api/exploration/findings`; **no history endpoint** |
| Retests | `finding_retests`, `agent` retest flow | verdict, status, notes, summary, evidence, timestamps | `GET/POST /api/exploration/findings/{id}/retests`, `/retests/active` |
| Secret intelligence | `secretscan/`, `agent/secret_scan`, stored as findings with `vulnclass="secret"` | redacted value, salted hash, rule id/name, location, entropy, confidence, severity, tags; raw secret never stored | findings list filters (`vulnclass`, `severity`, `q`), detail, export |
| Dependency intelligence + CVSS v4 | `depscan/`, `agent/dependency_scan`, stored as findings with `vulnclass="dependency"` | package/version/source, OSV id + aliases, fixed versions, ranges, severity, CVSS score/vector, references, details | findings list filters/detail/export; scan facts are exploration facts |
| Attack graph | `attackgraph/` over `db.AttackGraphInput` | assets, findings, credentials (no secret), deterministic paths/impacts/rankings/exclusions | **no endpoint** (only used inside the report and agent tool) |
| Fix planner | `remediation/` over the same input + graph | ordered actions, root causes, guidance, retest status, paths closed, coverage | **no structured endpoint**; embedded in `GET /api/report` Markdown |
| Stateful HTTP | `httpseq/`, `agent/http_sequence` | tool-call input (steps/variables) + output (per-step status, durations, preview, cookie/extracted names, traffic ids); traffic captures | `/api/commands` (tool input/output), `/api/traffic` (captured exchanges) |
| CVE knowledge | `cvekb/`, embedded `corpus.json` (11 curated entries) | version, source, entries: CVE, title, severity, product/aliases, affected ranges, check inputs, manual review, remediation, references | **no endpoint**; used by the `cve_lookup` agent tool |
| AI budgets/safeguards | `agent/budget.go`, `server/engine_budget.go`; env-only limits | configured task/intent token+turn caps; spend restored from `llm_usage`; runtime dispatch/wrap-up state in memory | `/api/tokens/usage`, `/api/tokens/daily`, `/api/exploration/tokens`, `/api/llm/records/by-model`, task DTO `tokens`; **no budget endpoint** |
| Finding dedup/evidence | `db.RecordFindingTx`, unique dedup key, `finding_traffic_bindings` | duplicate admission returns the existing finding and rebinds evidence; traffic bindings, evidence versions, stale-report flag | findings list/detail + traffic binding endpoints |

## 3. Integration decisions per required module

Legend: **Reuse** = existing endpoint/data; **Add** = thin read-only endpoint over an existing package; **Missing** = no backend contract, must be documented and not faked.

### A. Verification
- UI: new `/function/verification` page (task filter + status filter) and a history panel.
- Finding list, PoE, status, note, counterevidence, confidence rationale, assets, timestamps, retest status: **Reuse** findings list/detail + retests.
- Verification history (every run, probe, comparison, reasoning, limitations, request counts): **Add** `GET /api/exploration/findings/{id}/verifications`.
- Evidence references: run evidence reduced to method/URL/status/hashes/duration (raw headers/bodies withheld from the history API).
- Actions: "Retest" **Reuse** existing retest API; "View finding" reuses detail. "Verify now" / "Re-run verification" are **Missing** (verification is agent-tool driven; no HTTP trigger) and must be explained, not rendered as a working button.

### B. Secret Intelligence
- UI: `/function/secrets`.
- Data: **Reuse** findings list with `vulnclass=secret`; columns from name/summary/severity/assets/time; detail from finding detail.
- Redaction: summary/evidence already contain only the redacted value + hash; the UI never requests traffic bodies for secret findings.
- Filters: severity + free-text search **Reuse**. Structured secret-type filtering is **Missing** (backend stores the rule name only inside the finding name/summary; no field). UI uses search, documented.
- Export: **Reuse** `findings/export` filtered by `vulnclass=secret`.
- Validation status: secret scanner does not validate liveness; finding `verification_status` belongs to the HTTP verification engine. UI states "not validated" rather than inventing a status.

### C. Dependency Intelligence
- UI: `/function/dependencies`.
- Data: **Reuse** findings list with `vulnclass=dependency`; detail evidence parsed into rows (package, version, source/manifest, fixed versions, affected ranges, severity, CVSS score/vector, references).
- "Scanned project / manifest files": derived from the finding's `Source`/asset fields; scan facts remain in the exploration graph. No separate scan record API — documented.
- Actions: filter vulnerable only (severity/status/search) and export **Reuse**. "Start scan" is **Missing** (agent tool only) — no button.
- CVSS v4: displayed from the score/vector stored in the finding evidence. No independent CVE endpoint is invented.

### D. Attack Graph
- UI: `/function/attack-graph` + task detail tab.
- Data: **Add** `GET /api/tasks/{id}/attack-graph` returning `attackgraph.Build` result (summary, entry points, impact assets, paths with steps, ranked findings, hypotheses, exclusions).
- Graph rendering: nodes/edges derived from path steps and impact nodes; zoom/pan/selection via `@xyflow/react`. Assets that appear in no path are not returned by the analytics layer — documented limitation, not fabricated.
- Filters: path hypothesis/compromised toggle, finding rank table, impact panel, exclusion list. No graph writes.

### E. Smart Fix Planner
- UI: `/function/fix-planner` + task detail tab.
- Data: **Add** `GET /api/tasks/{id}/fix-plan` returning `remediation.Plan` result (summary, actions, skipped findings, uncovered paths).
- Retest status: comes from the plan (`verified_fixed`, `regressed`, `retest_inconclusive`, `pending_retest`) and links to the retest panel.
- No "mark fixed" control: the backend has no such write; only a completed retest verdict can mark an action verified. Documented in the UI.

### F. Stateful HTTP Sequences
- UI: `/function/http-sequences`.
- Data: **Reuse** `/api/commands` filtered to the `http_sequence` tool; parse the recorded input (steps, methods, URLs, header names, variable names) and output (completed, per-step status/duration/preview/traffic id/error). Variables, header values and bodies are not rendered.
- Captured evidence: traffic ids are displayed and copyable; captures are viewable on the existing Traffic page.
- Create/edit/delete/execute: **Missing** at the HTTP layer. `http_sequence` is agent-tool driven and the tool writes nothing; no editor or run button is added.

### G. CVE Knowledge
- UI: `/function/cve-knowledge`.
- Data: **Add** `GET /api/cve-knowledge` (corpus, count, SHA-256, server-side search) and `GET /api/cve-knowledge/{cve}`.
- Corpus is explicitly labelled "11 curated entries", version/source shown; not presented as a global CVE database.
- CVSS: the corpus does not carry CVSS scores/vectors (severity only) — labelled as a corpus limitation. CVSS v4 values remain visible on dependency findings.
- "Link relevant findings": **Add** `GET /api/tasks/{id}/cve-matches` (existing `CVEMatchInput` + `cvekb.Lookup`) and a link to findings search by CVE.

### H. AI budget and usage
- Task overview: token totals by model already exist; add a budget card.
- Data: **Add** `GET /api/tasks/{id}/budget` returning configured task/intent caps (env), spend from the `llm_usage` ledger, computed remaining, exhausted flag, and live dispatch/wrap-up state when the engine ledger exists.
- No editing: budgets stay environment-only. UI states limits are read-only. Tool-execution limits are not exposed by the backend — documented as unavailable.

### I. Finding intelligence / evidence
- **Reuse** existing findings list/detail: dedup is already server-side (one row per identity), verification badges, PoE, traffic evidence count, evidence versions, stale report flag, assets, retest state.
- Add links from the new modules to the existing finding detail and traffic evidence viewer; no duplicate finding logic added.

## 4. New HTTP contracts (read-only)

| Method + path | Source | Output |
| --- | --- | --- |
| `GET /api/exploration/findings/{id}/verifications?limit=50` | `db.ListFindingVerifications` | `{runs:[{id, finding_id, task_id, state, vuln_class, probe, poe, comparison, reasoning, limitations, evidence:[{side, method, url, request_sha256, response_status, response_sha256, duration_ms, final_url, error}], error, requests, created_at}]}` |
| `GET /api/tasks/{id}/attack-graph` | `db.AttackGraphInput` + `attackgraph.Build` | `attackgraph.Result` |
| `GET /api/tasks/{id}/fix-plan?max_items=50` | same input + `remediation.Plan` | `remediation.Result` |
| `GET /api/tasks/{id}/budget` | env budgets + `db.TaskLLMSpend` + live ledger | `{configured, limits, intent_limits, spent, remaining, exhausted, ledger_live, dispatch_allowed, at_wrapup_reserve, worker_estimate}` |
| `GET /api/tasks/{id}/cve-matches?cve=&product=&limit=` | `AssetStore.CVEMatchInput` + `cvekb.Lookup` | `cvekb.Result` |
| `GET /api/cve-knowledge?q=&severity=&product=` | `cvekb.Load` + `SHA256` | `{version, source, sha256, total, entries}` |
| `GET /api/cve-knowledge/{cve}` | `cvekb.Load` | `{version, source, sha256, entry}` |

All routes sit behind the existing JWT/CORS middleware. No route writes data, changes auth, touches migrations, or changes F1/F2/F3 behaviour.

## 5. Explicitly missing contracts (not simulated)

- Triggering `verify_finding` or `http_sequence` from the dashboard.
- Creating/editing/executing HTTP sequences as stored resources.
- Starting `dependency_scan` / `secret_scan` from the dashboard.
- Structured secret-type and dependency-package indexes.
- Persisted budget limits or tool-execution quotas.
- A full attack-graph topology returning assets outside derived paths.
- Retest-driven "mark fixed" actions beyond the existing retest flow.

These are displayed as read-only explanations in the UI and listed in the final report.

## 6. What shipped (post-implementation)

The authoritative record is [`ARTEX_UI_INTEGRATION_REPORT.md`](ARTEX_UI_INTEGRATION_REPORT.md); this table is the quick status.

| Module | Route(s) | Status | Notes |
| --- | --- | --- | --- |
| A Verification | `/function/verification`; finding detail | PARTIAL | History via `GET /api/exploration/findings/{id}/verifications`; retest reuses existing API; no HTTP verify trigger |
| B Secret Intelligence | `/function/secrets` | PASS | Allowlist-redacted evidence only; raw values never requested or rendered |
| C Dependency Intelligence | `/function/dependencies` | PARTIAL | Package/version/CVSS/fixed versions/license from finding evidence; no start-scan trigger |
| D Attack Graph | `/function/attack-graph`; task "Attack graph" tab | PARTIAL | `@xyflow/react` pan/zoom/select/filters; derived paths only |
| E Fix Planner | `/function/fix-planner`; task "Fix plan" tab | PARTIAL | Ordered actions + retest status; no "mark fixed" |
| F HTTP Sequences | `/function/http-sequences` | PARTIAL | Parsed steps + traffic ids; header/body values withheld; no CRUD/execute |
| G CVE Knowledge | `/function/cve-knowledge` | PASS | 11 curated entries, version/SHA shown; per-task matches tab |
| H AI budget & usage | `/function/ai-usage`; overview budget card | PARTIAL | Caps/spend/remaining from env + ledger; tool quotas not exposed |
| I Finding intelligence | existing findings list/detail | PASS | Shared verification badge, history panel, links from A–H |

New read-only endpoints are listed in §4 and registered in `server/server.go` behind `requireAuth`. Two runtime `nil`-slice crashes found during populated E2E (attack graph, CVE matches) were fixed by normalising API arrays to `[]` before render.
