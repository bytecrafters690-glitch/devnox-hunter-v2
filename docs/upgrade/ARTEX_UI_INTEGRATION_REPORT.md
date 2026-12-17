# ARTEX — Backend-to-Frontend UI Integration Report

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

Date: 2026-11-21
Scope: expose the capabilities delivered in Phases 1–8 through the **existing** Next.js dashboard.
Baseline commit: `e01c41e` (baseline: ARTEX working tree before upgrade program). Working tree is intentionally uncommitted; see §3 and §9.
Authoritative companions: [`ARTEX_UI_INTEGRATION_MAP.md`](ARTEX_UI_INTEGRATION_MAP.md) (pre-implementation map), [`FINAL_AUDIT_HANDOVER.md`](FINAL_AUDIT_HANDOVER.md) (backend audit), [`REMAINING_VALIDATION_REPORT.md`](REMAINING_VALIDATION_REPORT.md).

Status legend used throughout: **PASS** (executed, observed working), **PARTIAL** (the supported backend capability is exposed; a named capability is intentionally absent because no backend contract exists), **NOT RUN** (not executed, with the reason).

Deferred and untouched by design: **F1 spawn target gate**, **F2 MCP private-address/DNS-rebinding check**, **F3 Windows evidence fsync**. No file implementing them was modified in this phase, and the UI only reflects their existing behaviour.

---

## 1. Existing frontend architecture discovered

| Item | Finding |
| --- | --- |
| Framework | Next.js 16 App Router (Turbopack dev, static export supported), React 19, TypeScript 5.9 |
| Styling | Tailwind v4 + shadcn/radix primitives in `web/src/components/ui` |
| Navigation | `web/src/navigation/sidebar/sidebar-items.ts`; grouped sidebar with `t()` labels; group "Intelligence" was added for the new modules |
| API client | `web/src/lib/api.ts` — `http<T>()` fetches relative `/api*`, attaches `Bearer` from `localStorage.artex_token`, clears session + redirects on 401; typed `get/post/put/patch/del` helpers; an `arr()` helper normalises Go `nil` slices |
| Types | `web/src/lib/types.ts` (domain DTOs) |
| i18n | `web/src/i18n/index.ts`; English key fallback with a Turkish dictionary in `web/src/i18n/locales/tr.json`; `lint` gate `npm run test:i18n` |
| Existing data UI | findings list/detail, task detail tabs (overview, exploration graph, findings, retests, report), traffic, tool executions, LLM records, dashboard usage charts |
| Charts/graphs | recharts, `@xyflow/react` (used by the new attack-graph view and the existing exploration graph) |
| Auth | every `/api/*` route sits behind `s.cors(s.requireAuth(mux))` (`server/server.go:1074`); `/api/auth/*` and `/api/health` are exempt inside `requireAuth`. No new auth mechanism was introduced |
| Dev proxy | `next.config` rewrites `/api/:path*` → `http://localhost:8787`; dev SSE connects directly to `:8787` |
| Backend origin policy | CORS/CSRF allowlist defaults to `localhost`/`127.0.0.1:5173`, override `ARTEX_CORS_ORIGINS` |

The integration was implemented as additions to this architecture. No existing page, navigation entry, auth flow or design token was removed or replaced.

## 2. Backend-to-frontend mapping for every feature

| Module | Backend capability (source) | Frontend route | Endpoint(s) used | Result |
| --- | --- | --- | --- | --- |
| A Verification | `verification/`, `agent/verify_finding`, `finding_verifications`, retests | `/function/verification`, finding detail | `GET /api/exploration/findings` (+filters), `GET /api/exploration/findings/{id}`, **new** `GET .../{id}/verifications`, existing retest endpoints | PARTIAL |
| B Secret Intelligence | `secretscan/`, `agent/secret_scan` → findings `vulnclass="secret"` | `/function/secrets` | findings list/detail/export filtered by `vulnclass` | PASS |
| C Dependency Intelligence | `depscan/`, `agent/dependency_scan` → findings `vulnclass="dependency"` | `/function/dependencies` | findings list/detail/export filtered by `vulnclass` | PARTIAL |
| D Attack Graph | `attackgraph.Build` over `db.AttackGraphInput` | `/function/attack-graph`, task detail "Attack graph" tab | **new** `GET /api/tasks/{id}/attack-graph` | PARTIAL |
| E Smart Fix Planner | `remediation.Plan` over graph + findings + retests | `/function/fix-planner`, task detail "Fix plan" tab | **new** `GET /api/tasks/{id}/fix-plan` | PARTIAL |
| F Stateful HTTP Sequences | `httpseq/`, `agent/http_sequence` activity + traffic captures | `/function/http-sequences` | `GET /api/commands` (filtered to `http_sequence`), existing traffic page | PARTIAL |
| G CVE Knowledge | `cvekb` embedded corpus (11 entries) | `/function/cve-knowledge` | **new** `GET /api/cve-knowledge`, `GET /api/cve-knowledge/{cve}`, **new** `GET /api/tasks/{id}/cve-matches` | PASS |
| H AI budget & usage | `agent/budget.go`, `server/engine_budget.go`, `llm_usage` ledger | `/function/ai-usage`, task overview card | existing `/api/tokens/*`, `/api/exploration/tokens`, `/api/llm/records/by-model`; **new** `GET /api/tasks/{id}/budget` | PARTIAL |
| I Finding intelligence | dedup, verification status, PoE, traffic bindings, evidence versions | existing findings list/detail + links from A–H | existing findings/retest/traffic endpoints | PASS |

## 3. New/modified UI pages and components

New pages (all under the existing `(main)` layout and sidebar):

| File | Purpose |
| --- | --- |
| `web/src/app/(main)/function/verification/page.tsx` | Verification workbench: task picker, status summary, findings with a row id |
| `web/src/app/(main)/function/secrets/page.tsx` | Secret intelligence (allowlisted, redacted evidence only) |
| `web/src/app/(main)/function/dependencies/page.tsx` | Dependency intelligence (OSV/CVSS from finding evidence) |
| `web/src/app/(main)/function/attack-graph/page.tsx` | Attack graph with `@xyflow/react` pan/zoom/select + ranked findings/exclusions |
| `web/src/app/(main)/function/fix-planner/page.tsx` | Ordered remediation actions with retest status |
| `web/src/app/(main)/function/http-sequences/page.tsx` | Recorded multi-step sequences; metadata only, no header/body values |
| `web/src/app/(main)/function/cve-knowledge/page.tsx` | Curated corpus browser + per-task CVE matches |
| `web/src/app/(main)/function/ai-usage/page.tsx` | Ledger-driven usage/budget view |

New shared components:

| File | Purpose |
| --- | --- |
| `web/src/components/intelligence-findings-view.tsx` | Shared findings table used by secrets and dependencies; secret evidence allowlist |
| `web/src/components/attack-graph-view.tsx` | Graph renderer + filters; normalises `nil` slices from Go |
| `web/src/components/fix-plan-view.tsx` | Fix-plan renderer; normalises `nil` slices |
| `web/src/components/verification-history-panel.tsx` | Verification history (metadata only) embedded in finding detail |
| `web/src/components/verification-badge.tsx` | Extracted from findings-table so lists and detail share one badge |
| `web/src/components/task-budget-card.tsx` | Task budget card on the overview tab |
| `web/src/components/task-picker.tsx` | Task selector shared by the analytics pages |

Modified existing files:

| File | Change |
| --- | --- |
| `web/src/navigation/sidebar/sidebar-items.ts` | Added "Intelligence" group with the eight routes (lines 95–102) |
| `web/src/app/(main)/function/tasks/detail/page.tsx` | Added "Attack graph" and "Fix plan" tabs |
| `web/src/app/(main)/function/tasks/detail/_tabs/overview-tab.tsx` | Mounted `TaskBudgetCard` |
| `web/src/app/(main)/function/findings/_components/findings-table.tsx` | Uses shared `VerificationBadge`; link into verification history |
| `web/src/app/(main)/function/findings/detail/page.tsx` | Mounted `VerificationHistoryPanel` |
| `web/src/lib/api.ts` | Added typed helpers for the new read-only endpoints |
| `web/src/lib/types.ts` | Added DTOs for verification runs, attack graph, fix plan, budget, CVE corpus/matches |
| `web/src/i18n/locales/tr.json` | Added Turkish entries for every new English key |
| `server/integration_api.go` | New read-only handlers |
| `server/server.go` | Route registration (lines 812–815, 872–873, 879), behind `requireAuth` |

No migration, key, user-data or auth change was made.

## 4. API endpoints used

New read-only endpoints (all behind the existing JWT/CORS middleware; none writes data):

| Method + path | Handler | Output |
| --- | --- | --- |
| `GET /api/exploration/findings/{id}/verifications?limit=` | `findingVerifications` (`server/integration_api.go`) | verification runs with evidence reduced to side/method/url/request SHA-256/response status+hash/duration/final url/error |
| `GET /api/tasks/{id}/attack-graph` | `taskAttackGraph` | `attackgraph.Result` |
| `GET /api/tasks/{id}/fix-plan?max_items=` | `taskFixPlan` | `remediation.Result` |
| `GET /api/tasks/{id}/budget` | `taskBudget` | configured caps, spend, remaining, exhausted, live ledger state |
| `GET /api/tasks/{id}/cve-matches?cve=&product=&limit=` | `taskCVEMatches` | `cvekb.Result` |
| `GET /api/cve-knowledge?q=&severity=&product=` | `cveKnowledgeList` | corpus version/source/SHA-256/total/entries |
| `GET /api/cve-knowledge/{cve}` | `cveKnowledgeEntry` | single corpus entry + corpus metadata |

Existing endpoints reused (unchanged): `GET /api/exploration/findings` (+ `stats`, `groups`, `asset-tree`, `export`), `GET /api/exploration/findings/{id}`, retest endpoints (`GET/POST .../{id}/retests`, `GET .../retests/active`), `PATCH .../{id}`, `GET /api/commands`, traffic endpoints, `/api/tokens/usage|daily`, `/api/exploration/{id}/tokens`, `/api/llm/records/by-model`, `/api/tasks*`.

## 5. Features fully integrated

| Feature | What the UI does | Evidence |
| --- | --- | --- |
| Secret findings display | Lists `vulnclass=secret` findings; detail sheet renders **only** an allowlist (`Rule, Description, Location, Redacted value, Value hash, Entropy, Tags, Rule source, Line (secret replaced)`) and shows "Raw secret withheld" | E2E screenshot `screenshots/ui-integration-secrets.png`; `intelligence-findings-view.tsx` |
| Dependency findings display | Package/version/vulnerability/severity/fixed versions/CVSS score+vector/references/license note from finding evidence | E2E (dependency sheet showed CVSS 7.4 v3.1, fixed versions, license note) |
| Verification history | Per-finding run history with state, probe, PoE, comparison, reasoning, limitations and sanitised request metadata; no headers/bodies | E2E (`ui-integration-verification.png`); a fixture run containing a plaintext `SUPERSECRET` string rendered **without** that string |
| CVE corpus browse/search | Searchable 11-entry curated corpus with version + SHA-256 displayed, explicitly labelled as curated (not a global DB) | E2E (`ui-integration-cve-knowledge.png`); `TestIntegrationCVEKnowledge` PASS |
| CVE → findings | `cve-matches` tab lists matching findings for a task | E2E: 0 matches empty state rendered after null normalisation |
| Task budget card | Environment-configured caps + ledger spend + remaining; states limits are read-only | `TestIntegrationTaskBudgetReportsSpend` PASS |
| Global AI usage | Global/profile/per-model usage from the ledger, provider/model breakdown | E2E populated state |
| Finding verification badge | Shared badge shows "Verified L{poe}" or status; renders nothing when absent | Findings table + detail after refactor |
| Export (secrets/dependencies) | Buttons call the existing filtered `findings/export` endpoint | Wired; see §10 for the exercise note |

## 6. Features partially integrated

| Module | Exposed | Deliberately absent (no backend contract) |
| --- | --- | --- |
| A Verification | Finding status/PoE/note/confidence, run history, retest status + link to existing retest flow | "Verify now" / "Re-run verification" — verification is agent-tool driven; there is no HTTP trigger. Rendered as an explanatory note, never as a disabled-looking fake button |
| C Dependencies | All recorded scan evidence; filter/search; export | "Start scan" — `dependency_scan` is an agent tool only. No button added |
| D Attack Graph | Paths, steps, impact assets, ranked findings, hypotheses, exclusions, pan/zoom/select/filters | Full topology of assets that appear in no path — the analytics layer does not return them. Documented in the UI, not fabricated |
| E Fix Planner | Ordered actions, priorities, steps, retest status, coverage | Any "mark fixed" control — only a completed retest verdict can verify an action; a fix plan does not fix anything. The page carries an explicit banner |
| F HTTP Sequences | Parsed steps/methods/URLs/status/durations/preview/traffic ids; cookie and extracted-variable **names** only | Create/edit/execute as stored resources — the tool writes nothing and there is no HTTP resource. No editor or run button |
| H AI budget | Caps, spend, remaining, exhaustion, live dispatch state | Tool-execution quotas — not exposed by the backend; stated as unavailable |

## 7. Missing backend endpoints or contracts (not simulated)

These are shown in the UI as read-only explanations and are **not** rendered as working controls.

| Capability | Why it is missing | Contract that would be needed (not implemented) |
| --- | --- | --- |
| Trigger a verification run | `verify_finding` runs inside the agent loop with the task's gate/egress; no HTTP entrypoint | `POST /api/tasks/{task}/findings/{id}/verify` → `{run_id}`; async status via existing history endpoint |
| Trigger secret/dependency scans | `secret_scan` / `dependency_scan` are agent tools bound to task context | `POST /api/tasks/{task}/scans` `{tool, target, options}` → `{scan_id}` + a results endpoint |
| CRUD/execute HTTP sequences | Sequences are one-shot tool calls persisted only as activity rows | `GET/POST /api/tasks/{task}/http-sequences`, `POST .../{id}/run`; store steps server-side |
| Mark a finding fixed | Only a retest verdict establishes fixed state | Reuse retest flow (`POST .../retests`); no separate "fixed" write exists by design |
| Structured secret-type / dependency-package filters | Rule name and package live inside finding name/summary/evidence, not as columns | `GET /api/exploration/findings?rule=`, `?package=` server-side filters |
| Persisted budget editing / tool quotas | Budgets are environment-only (`ARTEX_TASK_BUDGET_TOKENS`, …) and tool quotas are not modelled | `GET/PUT /api/tasks/{task}/budget`, a tool-quota config surface |
| Full attack-graph topology | `attackgraph.Build` emits derived paths, not the complete node set | An endpoint returning all assets/hosts/edges with isolated nodes flagged |
| CVSS in the CVE corpus | The 11 curated entries carry severity only | Enrich `corpus.json`; the UI already labels the absence |
| Global CVE database | Only the embedded curated corpus exists | Out of scope; the UI states "11 curated entries", not a feed |

## 8. Security considerations

- **Secrets never surface.** Secret detail rendering is allowlist-based in `intelligence-findings-view.tsx`; any evidence key not on the allowlist (including accidentally-added plaintext) is dropped. The verification history API strips headers/bodies and returns only hashes/sizes/status/duration. The E2E fixture proved a plaintext marker in stored evidence was not rendered.
- **Read-only surface.** All seven new endpoints are `GET`; none writes, mutates auth, runs migrations, or changes F1/F2/F3 behaviour. They are registered on the same mux wrapped by `s.cors(s.requireAuth(mux))` (`server/server.go:1074`), so they inherit JWT enforcement and the CSRF/Origin guard.
- **Auth preserved.** Login is unchanged; the new pages redirect to `/login` on 401 exactly like existing pages (shared `http<T>()`).
- **No plaintext leakage in state/logs.** Secret pages filter findings client-side to the allowlisted fields; sequence pages never read header/body values, only names and traffic ids. No secret value is placed in URL query strings or console output.
- **No fake data.** Every value originates from a live API response; empty responses render explicit empty states. Go `nil` slices (encoded as JSON `null`) are normalised to `[]` so lists/empty states are correct rather than crashing.
- **Constraints honoured.** No DB migration, key rotation, user-data change, endpoint removal, or auth redesign. F1/F2/F3 code paths untouched.

## 9. Build, lint and type-check results

Executed in this phase (2026-11-21), from `web/` unless noted:

| Command | Result | Evidence |
| --- | --- | --- |
| `npx tsc --noEmit` | **PASS** | EXIT=0 |
| `npm run test:i18n` | **PASS** | `i18n: 2844 literal keys checked against 2902 tr.json entries` |
| `npm run build` | **PASS** | EXIT=0; all new routes prerendered (`/function/{verification,secrets,dependencies,attack-graph,fix-planner,http-sequences,cve-knowledge,ai-usage}`) |
| `npx biome check --diagnostic-level=error` on the 14 new/changed UI files | **PASS** | 0 errors (after adding two justified `biome-ignore` comments: a manual-refresh dependency and intentional `||` empty-string fallback) |
| `npx biome check --diagnostic-level=error src` (whole app) | **BASELINE** | 196 pre-existing errors (formatter/import-order in files this phase did not touch, e.g. `src/proxy.ts`, and `function/findings/page.tsx` which is byte-identical to the baseline commit). Not introduced by this phase |
| `go build ./...` | **PASS** | EXIT=0 |
| `go vet ./server ./db` | **PASS** | EXIT=0 |
| `go test ./server -run TestIntegration -count=1` with `ARTEX_PG_DSN` set to scratch Postgres | **PASS** | 4/4: `TestIntegrationVerificationHistorySanitizesEvidence`, `TestIntegrationTaskAnalyticsEndpoints`, `TestIntegrationTaskBudgetReportsSpend`, `TestIntegrationCVEKnowledge` |
| Full Go suite (`go test ./...`) | **NOT RUN to green** | Pre-existing environment failures unrelated to this phase (Windows symlink privilege, F3 evidence fsync "Access is denied", PowerShell 5.1 python stub, POSIX path assumptions). Deferred by operator; the four UI-facing integration tests pass with a DSN |

`npx biome check` on a single baseline-unchanged file still reports formatter errors; that file is not part of this phase's diff.

## 10. Browser/E2E test results

Environment: Windows 11, live backend `go run ./cmd/artex -addr 127.0.0.1:8787` against a **scratch** PostgreSQL database, Next dev server with the `/api` rewrite, real login through `/setup`.

Overall: **PASS** for navigation, route rendering, populated rendering, redaction, and empty states. **NOT RUN**: no Playwright/automated browser suite exists in the repo; E2E was driven interactively through the browser connector. Export download clicks were wired to the existing endpoint but not click-tested in this run.

Steps and observations:

1. Completed setup/login through `/setup`; confirmed the JWT session and sidebar render.
2. Sidebar "Intelligence" group shows all eight entries and every route loads under the existing layout.
3. Empty states: with no data, every page renders an explicit empty state instead of crashing.
4. Populated state: created a task through the "New task" dialog, then inserted minimal, disclosed temporary fixtures into the scratch DB (one secret finding, one dependency finding, one verification run, one `http_sequence` activity pair, one exploration-node finding) and observed:
   - **Secrets** (`ui-integration-secrets.png`): table + detail sheet show allowlisted redacted fields and "Raw secret withheld".
   - **Dependencies**: sheet shows CVSS 7.4 / v3.1 vector, fixed versions, license note; `pending` + `unverified` badges.
   - **Verification** (`ui-integration-verification.png`): finding `[high] secret (#1)` with 1 run; history shows metadata only; the stored plaintext marker was **not** displayed.
   - **HTTP sequences**: sheet renders 2 steps, recorded traffic ids, cookie/extracted-variable **names**, redacted body preview; no header/body values.
   - **Fix planner** (`ui-integration-fix-planner.png`): 2 actions (`credential_rotation`, `dependency_update`) plus the "A plan does not fix anything" banner.
   - **Attack graph** (`ui-integration-attack-graph.png`): summary plus 2 excluded findings with reasons; pan/zoom/select and filters operate.
   - **CVE knowledge** (`ui-integration-cve-knowledge.png`): 11 curated entries; matches tab renders 0 matches; corpus version `2026.11.21-1` and SHA-256 prefix `60514642eb120b24` displayed.
   - **AI usage / budget**: ledger view shows 2 calls, profile "Default", model `claude-opus-4-8`; task overview budget card renders caps and spend.
5. Two runtime defects were found during populated E2E and fixed:
   - **Attack graph** crashed with `Cannot read properties of null (reading 'length')` because the backend returned `"impact_assets":null,"ranked_findings":null`. Fixed by normalising arrays after fetch in `attack-graph-view.tsx`.
   - **CVE matches** crashed the same way because `/api/tasks/1/cve-matches` returned `{"matches":null}`. Fixed by normalising `matches` to `[]` in the cve-knowledge page. `fix-plan-view.tsx` received the same defensive normalisation.
6. Cleanup: findings deleted through the real API (`DELETE /api/exploration/findings/{id}`, `DELETE /api/tasks/1`), remaining `llm_usage` fixture rows removed via `psql`, then verified zero rows in `tasks`, `explorations`, `findings`, `finding_verifications`, `activity`, `exploration_nodes`, `llm_usage`. Both servers were stopped (backend and web returned HTTP 000).

## 11. Screenshots of the actual integrated UI

All captured from the live dashboard against the scratch database:

- [`screenshots/ui-integration-secrets.png`](../../screenshots/ui-integration-secrets.png)
- [`screenshots/ui-integration-verification.png`](../../screenshots/ui-integration-verification.png)
- [`screenshots/ui-integration-attack-graph.png`](../../screenshots/ui-integration-attack-graph.png)
- [`screenshots/ui-integration-fix-planner.png`](../../screenshots/ui-integration-fix-planner.png)
- [`screenshots/ui-integration-cve-knowledge.png`](../../screenshots/ui-integration-cve-knowledge.png)

Pre-existing screenshots for earlier-established pages remain in the same directory.

## 12. Remaining limitations

- **No HTTP triggers** for verification, secret/dependency scans, or sequence execution (agent-tool only). Display is complete; initiation is not exposed.
- **Curated CVE knowledge**: exactly 11 embedded entries with severity (no CVSS). Presented as curated, not a global feed.
- **Attack graph** reflects derived paths/impacts, not a full topology; assets outside all paths are not shown (stated in the UI).
- **Fix planner** cannot mark anything fixed; only a completed retest does that.
- **Secret/dependency structured filtering** is limited to severity + free-text + verification status; there is no rule/package index.
- **Budgets** are environment-configured and read-only; tool-execution quotas are not modelled.
- **Go suite** is not green in this Windows environment for reasons documented as environment/deferred (F1/F3-adjacent and toolchain assumptions); this phase did not alter those areas. The four UI-facing integration tests pass.
- **Automated browser tests**: none exist in the repo; E2E was interactive. Export download clicks were not exercised (wired only).
- **F1/F2/F3** remain untouched. The dashboard reports existing behaviour accurately and makes no claims beyond what the backend exposes.

## Definition of Done — checklist

| Criterion | Status |
| --- | --- |
| Every supported new backend feature has a usable UI | PASS (supported subset; see §5/§6) |
| Existing dashboard navigation exposes those features | PASS (sidebar "Intelligence" group) |
| UI displays real backend data | PASS (live API, empty states) |
| Supported actions work against real APIs | PASS (read + existing retest/export wiring) |
| Authentication preserved | PASS (`requireAuth`, 401 redirect) |
| No fake/decorative controls | PASS (unsupported capabilities explained, not rendered as buttons) |
| Existing features still operational | PASS (build + existing routes render) |
| Frontend builds | PASS (`npm run build` EXIT=0) |
| PASS/PARTIAL/NOT RUN distinguished | PASS (this report) |
