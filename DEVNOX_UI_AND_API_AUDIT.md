# DEVNOX HUNTER — UI and API Audit

**Audit date:** 2026-11-29  
**Frontend pages:** 42  
**API client methods:** 366  
**Registered backend method/path pairs:** 377  
**Unique backend paths:** 317  
**UI/API verdict:** IMPLEMENTED BUT NOT FULLY VERIFIED

## 1. Scope and method

The audit traced:

1. Next.js page route.
2. Local component imports, up to three component levels.
3. Calls to the exported `api` object in `web/src/lib/api.ts`.
4. Corresponding Go handlers registered in `server/server.go` and route-specific files.
5. Relevant PostgreSQL/SQLite persistence and worker/execution paths.
6. Available runtime rows, browser evidence and authorization middleware.

A page with no direct `api.*` call is not automatically disconnected. For example, dependencies, secrets, verification, attack graph and fix planner delegate to child components. Those child calls were included in Appendix B.

This audit does **not** claim that every button was clicked. Browser verification covered four authenticated pages before the user interrupted the full sweep. Static API tracing and backend evidence cover the rest.

## 2. Frontend architecture

- Next.js 16.4.6 App Router.
- React 19.2.7 and TypeScript 5.9.
- Embedded production UI through the Go binary's `embedui` build tag.
- API client centralizes paths, auth headers, error handling and SSE URLs in `web/src/lib/api.ts`.
- Zustand/auth store holds the session.
- React Hook Form handles major forms.
- Zustand, XYFlow/G6 and Recharts support graphs and charts.
- Tailwind/Biome provide styling and static checks.

## 3. Page inventory and status

| Route | Primary implementation | Direct/component API reality | Status |
|---|---|---|---|
| `/` | Public landing page | No backend dependency; links to login/setup. | UI ONLY |
| `/login` | Login form | `authStatus`, `login`; token persisted. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/register` | Registration form | `register`; approval workflow exists. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/forgot` | Forgot-password form | `forgotPassword`. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/reset` | Reset-password form | `validateResetToken`, `resetPassword`. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/setup` | First-admin setup | `authStatus`, `initPassword`. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/chat` | Conversation/task chat and approvals | Streaming messages, upload, history, profiles, intercept approvals. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/dashboard` | Operational dashboard | Tasks, findings, traffic, agents, tools, skills, LLM usage. Admin-only aggregates are role-gated. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/tasks` | Task management | Create/control/archive/restore/category/template/credential-related flows. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/tasks/detail` | Task detail | Graph, intents, findings, LLM profiles, controls, fix plan. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/findings` | Findings table | List/filter/group/export/update/status/retest/deepen. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/findings/detail` | Finding detail | Evidence, traffic binding, verification, retest, severity/status. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/traffic` | Traffic explorer | Search/exchange/HAR import/export/delete/bind. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/assets` | Asset/company management | Assets, companies, scope, deletion. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/commands` | Tool execution history | Paginated commands and per-tool statistics. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/ai-usage` | Token/cost dashboard | Usage, task budget, model aggregation. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/llm-records` | Raw LLM recorder | List/detail/delete/recording setting. | CONFIGURED BUT NOT FUNCTIONAL |
| `/function/cve-knowledge` | CVE/intelligence browser | NVD, KEV/EPSS status, Exploit-DB, task matches. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/dependencies` | Dependency findings | Shared intelligence view; scan operation and findings export. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/secrets` | Secret findings | Shared intelligence view; secret scan and findings export. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/verification` | Verification workbench | Findings, verification history, verify/cancel operations. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/fix-planner` | Fix-plan viewer | Task picker and persisted fix-plan API. | PARTIALLY IMPLEMENTED |
| `/function/http-sequences` | HTTP sequence editor/runner | CRUD, run and cancel. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/function/attack-graph` | Attack graph | Graph entities/events/export and attack-path refresh. | PARTIALLY IMPLEMENTED |
| `/function/strategy` | Strategy/campaign console | Generate, decide, approve, start/pause/resume/cancel campaigns. | CONFIGURED BUT NOT FUNCTIONAL |
| `/function/validation` | Detection/remediation/retest console | Connectors, queries, attack paths, intelligence, remediation, retests. | PARTIALLY IMPLEMENTED |
| `/function/sync` | ScopeSentry sync | Datasource/projects/tasks/sync APIs. | CONFIGURED BUT NOT FUNCTIONAL |
| `/function/workspace` | Admin file manager | List/read/write/delete/mkdir/upload/download. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/advanced-tools` | Advanced tool console | Catalog, health, plans, runs, cancellation, Starkiller. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/agents` | Agent management | Agent CRUD, prompts, wrap-up, triggers, visibility. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/agents/detail` | Agent detail | Full agent configuration and prompt editing. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/tools` | Built-in/custom tool management | Catalog, bindings, custom tool test/CRUD. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/skills` | Skill manager | Files, metadata, upload, visibility, usage. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/mcp` | MCP manager | Server CRUD, discovery, visibility. | CONFIGURED BUT NOT FUNCTIONAL |
| `/system/llm` | LLM profiles/pool | Profile CRUD, models, test, pool reset. | PARTIALLY IMPLEMENTED |
| `/system/settings` | Global settings | Traffic, proxy, search, Python, workers, constraints. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/intercept` | Global interception policy | Rules, tool policy and LLM judge settings. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/intercept/assets` | Asset block rules | CRUD/toggle asset interception rules. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/intercept/approvals` | Intercept approvals | Pending/history/detail/decision/execution. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/notify` | Notification channels | Channel CRUD/test and notification settings. | CONFIGURED BUT NOT FUNCTIONAL |
| `/system/logs` | Live backend logs | SSE stream plus paginated history. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `/system/users` | User administration | Approve/disable/role/password reset. | IMPLEMENTED BUT NOT FULLY VERIFIED |

“Configured but not functional” above means the current deployment has no usable runtime state for the feature, not that its code is absent. For example, MCP servers exist but are disabled; LLM recording has zero records and is off; campaigns and strategy versions are empty.

## 4. Important UI-to-backend traces

### 4.1 Task creation and execution

`/function/tasks` → `api.createTask` → `POST /api/tasks` → `server.createTask` (`server/server.go:2065`) → manager/task store → `server.launchTask` (`server/goals.go:29`) → planner/worker engine → `tasks`, `explorations`, `exploration_nodes`, `activity`, `tool_usage`.

Runtime: six tasks, 1,092 exploration nodes, 44 tool runs and 28,071 LLM usage rows. This is a real persisted flow, not a decorative form.

### 4.2 Chat

`/chat` → `sendConversationMessage`/`stopConversation` → `/api/conversations/{id}/messages` and `/stop` → conversation worker/agent → `conversations`, `conversation_activities`, LLM provider → streamed result.

Runtime: 67 conversations and 5,308 conversation activities. Browser smoke passed `/chat`.

### 4.3 Findings and verification

`/function/findings` → `findingsPage` → `/api/exploration/findings` → scoped PostgreSQL queries. Detail page → `verifyFindingOperation` → `/api/tasks/{id}/findings/{finding_id}/verify` → job lifecycle → evidence comparison → `finding_verifications`.

Runtime: 44 findings, seven verification rows and 120 traffic bindings. Ten findings have `verified` verification status; all 44 findings remain `pending` in the separate workflow status.

### 4.4 Traffic

`/function/traffic` → traffic/exchange/HAR methods → `/api/traffic*` → SQLite traffic index/content-addressed blobs → owner-scoped reads and admin-only destructive operations.

Security note: traffic is plaintext at rest; see the security report.

### 4.5 Strategy and campaign

`/function/strategy` → `generateStrategy`, `strategyDecisions`, `startExecution`, `approveExecution` → `/api/tasks/{id}/strategy*` and `/execution*` → strategy package and campaign loop.

Runtime: zero strategy versions, decisions, campaigns, checkpoints and events. The UI is wired, but no successful current-deployment campaign is proven.

### 4.6 Validation

`/function/validation` → detection/remediation/retest APIs → connector adapters and lifecycle tables.

Runtime: zero detection connectors/runs, zero remediation records/verifications and one retest. The page exposes real operations, but most of its workflow is unexercised.

### 4.7 Settings

`/system/settings` → `settings`, `setSettings`, `detectPython`, `testWebSearch` → admin-only `/api/settings*` handlers → `settings` table and agent rebuild/config resolution.

Positive evidence: the page has loading guards, optimistic switches, rollback on several failures and real “test search” execution.

### 4.8 LLM recording

`/function/llm-records` → `llmRecords`, `llmRecordDetail`, `llmTasks`, delete and recording toggle → admin-only `/api/llm/records*` and `/api/settings`.

Current state: `llm_records` has zero rows and recording is off. This is not evidence that raw provider capture currently works.

## 5. Loading, empty and error states

### Good patterns observed

- Commands page has spinner, empty row, pagination bounds and detail sheet.
- LLM records distinguishes “recording off” from “no records” after settings load.
- Workspace handles binary/too-large files and reports failed read/write/delete/upload.
- Settings disables controls until loaded and rolls back several optimistic toggles.
- Logs page supports live tail, pause, clear, filters and older-history loading.

### Weak patterns observed

- Commands catches list/stat failures and silently replaces data with empty arrays (`web/src/app/(main)/function/commands/page.tsx:95`), so an API failure looks like “no records.”
- LLM records catches list/detail/delete failures without user-visible error feedback (`web/src/app/(main)/function/llm-records/page.tsx:218`).
- Settings swallows initial settings load failure (`web/src/app/(main)/system/settings/page.tsx:122`).
- Logs creates `EventSource` without an explicit error/reconnect indicator (`web/src/app/(main)/system/logs/page.tsx:68`); browser-native reconnect may occur, but the UI does not expose connection health.
- The audit did not verify every form's server-validation, permission-denied and stale-response behavior in a browser.

## 6. API architecture and authorization

The API is a single Go `net/http` mux. Route composition is:

```text
limitRequestBody
  └─ root mux
      ├─ /api/* → CORS → requireAuth → memberScope → endpoint mux
      ├─ /starkiller/* → separate ticket/cookie handler
      └─ /* → embedded Next.js UI
```

Evidence: `server/server.go:1334`.

### Authentication

- `/api/auth/*`, `/api/health` and `/api/ready` are exempt from JWT authentication (`server/auth.go:396`).
- Health returns only `{"ok":true}` without a valid token (`server/server.go:1363`).
- Other API routes require a session.
- Seven-day HS256 JWT.
- Frontend token stored in `localStorage` and a JavaScript cookie.
- Cookie-authenticated mutations receive CSRF origin checks; bearer requests are exempt (`server/cors.go:124`).

### Member isolation

- `memberScope` wraps the endpoint mux (`server/server.go:1337`).
- Task, conversation and finding IDs are ownership-checked (`server/identity.go:67`).
- Query parameters `task` and `task_id` are also checked (`server/identity.go:134`).
- Batch task/finding sets use `memberTaskSet` and `requireOwnedFindings` (`server/identity.go:224`, `server/identity.go:242`).
- Dashboard correctly avoids administrator-only aggregate calls for members (`web/src/app/(main)/dashboard/page.tsx:213`, `web/src/app/(main)/dashboard/page.tsx:221`).

### Administrator-only route families

Confirmed `adminOnly` wrappers include:

- User administration: `server/server.go:910`.
- Logs: `server/server.go:920`.
- Global settings: `server/server.go:1184`.
- Notifications: `server/server.go:1189`.
- Workspace: `server/server.go:1069`.
- Detection connector writes/health: `server/server.go:1058`.
- Global interception and rewrite rules: `server/server.go:1295`.
- ScopeSentry sync: `server/server.go:1259`.
- Global LLM configuration and usage records: `server/server.go:1096`, `server/server.go:1179`.

### Authorization gaps

Several global management route families are authenticated but not wrapped in `adminOnly`:

- Task categories/templates (`server/server.go:927`).
- Advanced tool configuration/runs (`server/server.go:988`).
- Most company management (`server/server.go:1107`).
- Agents/prompts/triggers (`server/server.go:1222`).
- Built-in/custom tools (`server/server.go:1244`).
- MCP (`server/server.go:1253`).
- Most skill mutations (`server/server.go:1265`).
- LLM profile CRUD (`server/server.go:1285`).

This is a backend authorization defect, not merely a hidden-menu issue. Any authenticated member may be able to invoke those handlers directly, subject to each handler's own checks.

## 7. Runtime API evidence

- `/api/health` returned HTTP 200 without credentials and did not expose service/version.
- `/api/ready` responded.
- Representative protected API routes returned 401 without a token.
- Temporary administrator token allowed read-only API inventory/browser checks.
- The temporary token, token file and browser profile were removed after checks.
- No current admin password was changed.
- No destructive API action was used as part of the audit.

## 8. Browser evidence

Passed authenticated navigation/render smoke:

- `/dashboard`
- `/chat`
- `/function/ai-usage`
- `/function/attack-graph`

Not completed:

- Remaining 38 routes.
- Full form/button matrix.
- Member-vs-admin visual permission matrix.
- Mobile/responsive behavior.
- Long-running stream disconnection/recovery.
- Real external-provider task completion under current quota conditions.

The bundled Chromium worked through direct Playwright Core. `playwright-cli` defaulted to a missing Chrome channel; this is a tooling configuration issue, not proof that the UI cannot run.

## 9. Frontend quality gates

| Check | Result |
|---|---|
| TypeScript | Passed. |
| Production frontend build | Passed. |
| Functional frontend tests | 18 passed. |
| Biome | Failed: 216 errors, 254 warnings, 905 infos across 177 files. |
| i18n | Failed: 207 missing `tr.json` entries. |
| npm audit | One critical, 12 high, eight moderate findings. |

## 10. UI/API defects and gaps

1. Global management APIs lack consistent administrator authorization.
2. Several pages convert API errors into empty states, hiding outages.
3. LLM recording is implemented but currently disabled/empty.
4. Strategy/campaign UI has no current runtime proof.
5. Detection/remediation UI has almost no runtime data.
6. ScopeSentry and MCP UI cannot be considered operational with disabled/unverified servers.
7. No complete browser interaction matrix was completed.
8. Raw LLM/traffic data can contain highly sensitive material; UI exposure must remain tightly authorized.
9. Static page-to-API tracing proves wiring, not successful server behavior for every call.

## Appendix A — Complete 377 API method/path inventory

Generated from Go 1.22+ `mux.HandleFunc`/`Handle` registrations. `{name}` and `{name...}` are route parameters; `*` is a wildcard method registration. This is a registration inventory, not a claim that every endpoint was called successfully.

## Appendix B — Complete 42-page component-to-API trace

Each row lists real methods on the exported `api` object found in the page or recursively imported local components (maximum depth three). `operation` is the shared async job endpoint. Raw `fetch`/`EventSource` calls are described in the narrative where relevant.

<!-- APPENDIX-GENERATED: api-routes -->

| # | Method | Registered path |
|---:|---|---|
| 1 | * | `/api/` |
| 2 | POST | `/api/active` |
| 3 | GET | `/api/advanced-tool-runs` |
| 4 | GET | `/api/advanced-tool-runs/{run}` |
| 5 | POST | `/api/advanced-tool-runs/{run}/cancel` |
| 6 | GET | `/api/advanced-tools` |
| 7 | GET | `/api/advanced-tools/capabilities` |
| 8 | GET | `/api/advanced-tools/starkiller/launch` |
| 9 | GET | `/api/advanced-tools/{tool}` |
| 10 | PUT | `/api/advanced-tools/{tool}` |
| 11 | GET | `/api/advanced-tools/{tool}/health` |
| 12 | POST | `/api/advanced-tools/{tool}/run` |
| 13 | GET | `/api/agents` |
| 14 | POST | `/api/agents` |
| 15 | DELETE | `/api/agents/{key}` |
| 16 | GET | `/api/agents/{key}` |
| 17 | PATCH | `/api/agents/{key}` |
| 18 | PUT | `/api/agents/{key}/config` |
| 19 | PUT | `/api/agents/{key}/prompt` |
| 20 | POST | `/api/agents/{key}/prompt/preview` |
| 21 | POST | `/api/agents/{key}/prompt/reset` |
| 22 | GET | `/api/agents/{key}/prompts` |
| 23 | GET | `/api/agents/{key}/triggers` |
| 24 | POST | `/api/agents/{key}/triggers` |
| 25 | GET | `/api/agents/{key}/variables` |
| 26 | GET | `/api/agents/{key}/visibility` |
| 27 | PUT | `/api/agents/{key}/visibility` |
| 28 | PUT | `/api/agents/{key}/wrapup` |
| 29 | POST | `/api/agents/{key}/wrapup/reset` |
| 30 | PUT | `/api/agents/{key}/wrapup/task-timeout` |
| 31 | POST | `/api/agents/{key}/wrapup/task-timeout/reset` |
| 32 | GET | `/api/asset-intercept/rules` |
| 33 | POST | `/api/asset-intercept/rules` |
| 34 | DELETE | `/api/asset-intercept/rules/{id}` |
| 35 | PUT | `/api/asset-intercept/rules/{id}` |
| 36 | POST | `/api/asset-intercept/rules/{id}/toggle` |
| 37 | DELETE | `/api/assets` |
| 38 | GET | `/api/assets` |
| 39 | POST | `/api/assets` |
| 40 | GET | `/api/assets/counts` |
| 41 | GET | `/api/audit` |
| 42 | POST | `/api/auth/change-password` |
| 43 | POST | `/api/auth/forgot` |
| 44 | POST | `/api/auth/init` |
| 45 | POST | `/api/auth/login` |
| 46 | POST | `/api/auth/register` |
| 47 | POST | `/api/auth/reset` |
| 48 | GET | `/api/auth/reset/validate` |
| 49 | GET | `/api/auth/status` |
| 50 | POST | `/api/chat` |
| 51 | GET | `/api/chat/mentions` |
| 52 | POST | `/api/chat/upload` |
| 53 | GET | `/api/commands` |
| 54 | GET | `/api/commands/stats` |
| 55 | GET | `/api/companies` |
| 56 | POST | `/api/companies` |
| 57 | POST | `/api/companies/reattribute` |
| 58 | DELETE | `/api/companies/{id}` |
| 59 | GET | `/api/companies/{id}` |
| 60 | POST | `/api/companies/{id}/scope` |
| 61 | GET | `/api/config/effective` |
| 62 | GET | `/api/conversations` |
| 63 | POST | `/api/conversations` |
| 64 | POST | `/api/conversations/delete/batch` |
| 65 | DELETE | `/api/conversations/{id}` |
| 66 | PATCH | `/api/conversations/{id}` |
| 67 | GET | `/api/conversations/{id}/messages` |
| 68 | POST | `/api/conversations/{id}/messages` |
| 69 | GET | `/api/conversations/{id}/messages/{seq}` |
| 70 | PATCH | `/api/conversations/{id}/profile` |
| 71 | POST | `/api/conversations/{id}/stop` |
| 72 | GET | `/api/conversations/{id}/target-pins` |
| 73 | POST | `/api/conversations/{id}/target-pins/{pid}/revoke` |
| 74 | GET | `/api/cve-exploits` |
| 75 | GET | `/api/cve-exploits/status` |
| 76 | POST | `/api/cve-exploits/sync` |
| 77 | GET | `/api/cve-knowledge` |
| 78 | GET | `/api/cve-knowledge/{cve}` |
| 79 | GET | `/api/detection/connectors` |
| 80 | PUT | `/api/detection/connectors/{name}` |
| 81 | PUT | `/api/detection/connectors/{name}/credentials` |
| 82 | POST | `/api/detection/connectors/{name}/health` |
| 83 | GET | `/api/exploration/activity` |
| 84 | GET | `/api/exploration/activity/history` |
| 85 | GET | `/api/exploration/activity/stream` |
| 86 | GET | `/api/exploration/activity/{seq}` |
| 87 | GET | `/api/exploration/findings` |
| 88 | GET | `/api/exploration/findings/asset-tree` |
| 89 | POST | `/api/exploration/findings/bulk-report-state` |
| 90 | POST | `/api/exploration/findings/bulk-status` |
| 91 | GET | `/api/exploration/findings/export` |
| 92 | GET | `/api/exploration/findings/groups` |
| 93 | GET | `/api/exploration/findings/retests/active` |
| 94 | GET | `/api/exploration/findings/stats` |
| 95 | DELETE | `/api/exploration/findings/{id}` |
| 96 | GET | `/api/exploration/findings/{id}` |
| 97 | PATCH | `/api/exploration/findings/{id}` |
| 98 | POST | `/api/exploration/findings/{id}/deepen` |
| 99 | GET | `/api/exploration/findings/{id}/lineage` |
| 100 | GET | `/api/exploration/findings/{id}/retests` |
| 101 | POST | `/api/exploration/findings/{id}/retests` |
| 102 | GET | `/api/exploration/findings/{id}/verifications` |
| 103 | GET | `/api/exploration/frontier` |
| 104 | GET | `/api/exploration/graph` |
| 105 | GET | `/api/exploration/intents` |
| 106 | POST | `/api/exploration/main-session/new` |
| 107 | GET | `/api/exploration/main-sessions` |
| 108 | GET | `/api/exploration/nodes` |
| 109 | GET | `/api/exploration/tokens` |
| 110 | POST | `/api/gc` |
| 111 | GET | `/api/health` |
| 112 | GET | `/api/intel/status` |
| 113 | POST | `/api/intel/sync` |
| 114 | GET | `/api/intercept/history` |
| 115 | GET | `/api/intercept/history/{id}` |
| 116 | GET | `/api/intercept/history/{id}/execution` |
| 117 | GET | `/api/intercept/judge` |
| 118 | PUT | `/api/intercept/judge` |
| 119 | GET | `/api/intercept/judge/usage` |
| 120 | GET | `/api/intercept/pending` |
| 121 | POST | `/api/intercept/pending/batch-decide` |
| 122 | GET | `/api/intercept/pending/{id}` |
| 123 | POST | `/api/intercept/pending/{id}/always-allow` |
| 124 | POST | `/api/intercept/pending/{id}/decide` |
| 125 | GET | `/api/intercept/rules` |
| 126 | POST | `/api/intercept/rules` |
| 127 | DELETE | `/api/intercept/rules/{id}` |
| 128 | PUT | `/api/intercept/rules/{id}` |
| 129 | POST | `/api/intercept/rules/{id}/toggle` |
| 130 | GET | `/api/intercept/task/{taskID}` |
| 131 | GET | `/api/intercept/tool-config` |
| 132 | PUT | `/api/intercept/tool-config` |
| 133 | GET | `/api/knowledge` |
| 134 | GET | `/api/knowledge/{kind}` |
| 135 | GET | `/api/llm` |
| 136 | POST | `/api/llm` |
| 137 | POST | `/api/llm/models` |
| 138 | GET | `/api/llm/pool` |
| 139 | POST | `/api/llm/pool/reset` |
| 140 | GET | `/api/llm/profiles` |
| 141 | POST | `/api/llm/profiles` |
| 142 | POST | `/api/llm/profiles/active` |
| 143 | DELETE | `/api/llm/profiles/{id}` |
| 144 | DELETE | `/api/llm/records` |
| 145 | GET | `/api/llm/records` |
| 146 | GET | `/api/llm/records/by-model` |
| 147 | GET | `/api/llm/records/tasks` |
| 148 | GET | `/api/llm/records/{id}` |
| 149 | GET | `/api/llm/retry-policy` |
| 150 | POST | `/api/llm/retry-policy` |
| 151 | POST | `/api/llm/test` |
| 152 | GET | `/api/logs` |
| 153 | GET | `/api/logs/history` |
| 154 | GET | `/api/logs/stream` |
| 155 | GET | `/api/mcp` |
| 156 | POST | `/api/mcp` |
| 157 | DELETE | `/api/mcp/{id}` |
| 158 | POST | `/api/mcp/{id}/refresh` |
| 159 | GET | `/api/mcp/{id}/tools` |
| 160 | GET | `/api/me` |
| 161 | GET | `/api/notify/channels` |
| 162 | POST | `/api/notify/channels` |
| 163 | DELETE | `/api/notify/channels/{id}` |
| 164 | PATCH | `/api/notify/channels/{id}` |
| 165 | POST | `/api/notify/channels/{id}/test` |
| 166 | GET | `/api/notify/deliveries` |
| 167 | POST | `/api/notify/deliveries/{id}/retry` |
| 168 | GET | `/api/notify/meta` |
| 169 | GET | `/api/nvd/cves` |
| 170 | GET | `/api/nvd/{cve}` |
| 171 | GET | `/api/ready` |
| 172 | GET | `/api/report` |
| 173 | GET | `/api/settings` |
| 174 | PUT | `/api/settings` |
| 175 | GET | `/api/settings/noise` |
| 176 | POST | `/api/settings/python/detect` |
| 177 | POST | `/api/settings/web-search/test` |
| 178 | POST | `/api/side-questions/{requestID}/cancel` |
| 179 | GET | `/api/side-questions/{requestID}/events` |
| 180 | GET | `/api/skill-gaps` |
| 181 | GET | `/api/skills` |
| 182 | POST | `/api/skills` |
| 183 | GET | `/api/skills/missing` |
| 184 | POST | `/api/skills/upload` |
| 185 | DELETE | `/api/skills/{name}` |
| 186 | POST | `/api/skills/{name}/dirs` |
| 187 | GET | `/api/skills/{name}/files` |
| 188 | DELETE | `/api/skills/{name}/files/{file...}` |
| 189 | GET | `/api/skills/{name}/files/{file...}` |
| 190 | PUT | `/api/skills/{name}/files/{file...}` |
| 191 | PUT | `/api/skills/{name}/meta` |
| 192 | GET | `/api/skills/{name}/usage` |
| 193 | GET | `/api/stats` |
| 194 | POST | `/api/sync/scopesentry/datasource` |
| 195 | GET | `/api/sync/scopesentry/projects` |
| 196 | GET | `/api/sync/scopesentry/status` |
| 197 | POST | `/api/sync/scopesentry/sync` |
| 198 | GET | `/api/sync/scopesentry/tasks` |
| 199 | GET | `/api/target-gate/exemptions` |
| 200 | PUT | `/api/target-gate/exemptions` |
| 201 | GET | `/api/target-gate/exemptions/history` |
| 202 | GET | `/api/task-archives` |
| 203 | POST | `/api/task-archives/delete/batch` |
| 204 | POST | `/api/task-archives/restore/batch` |
| 205 | DELETE | `/api/task-archives/{id}` |
| 206 | GET | `/api/task-archives/{id}` |
| 207 | POST | `/api/task-archives/{id}/restore` |
| 208 | GET | `/api/task-categories` |
| 209 | POST | `/api/task-categories` |
| 210 | DELETE | `/api/task-categories/{id}` |
| 211 | PATCH | `/api/task-categories/{id}` |
| 212 | GET | `/api/task-templates` |
| 213 | POST | `/api/task-templates` |
| 214 | DELETE | `/api/task-templates/{id}` |
| 215 | PATCH | `/api/task-templates/{id}` |
| 216 | GET | `/api/tasks` |
| 217 | POST | `/api/tasks` |
| 218 | POST | `/api/tasks/archive/batch` |
| 219 | POST | `/api/tasks/category/batch` |
| 220 | POST | `/api/tasks/control/batch` |
| 221 | DELETE | `/api/tasks/{id}` |
| 222 | GET | `/api/tasks/{id}` |
| 223 | PATCH | `/api/tasks/{id}` |
| 224 | GET | `/api/tasks/{id}/advanced-tools/plan` |
| 225 | GET | `/api/tasks/{id}/advanced-tools/runs` |
| 226 | GET | `/api/tasks/{id}/advanced-tools/runs/{run}` |
| 227 | POST | `/api/tasks/{id}/advanced-tools/runs/{run}/cancel` |
| 228 | POST | `/api/tasks/{id}/advanced-tools/{tool}/run` |
| 229 | POST | `/api/tasks/{id}/archive` |
| 230 | GET | `/api/tasks/{id}/asset-refs` |
| 231 | POST | `/api/tasks/{id}/assets` |
| 232 | DELETE | `/api/tasks/{id}/assets/{assetID}` |
| 233 | GET | `/api/tasks/{id}/attack-graph` |
| 234 | GET | `/api/tasks/{id}/attack-paths` |
| 235 | GET | `/api/tasks/{id}/attack-paths/events` |
| 236 | POST | `/api/tasks/{id}/attack-paths/refresh` |
| 237 | GET | `/api/tasks/{id}/budget` |
| 238 | PATCH | `/api/tasks/{id}/category` |
| 239 | GET | `/api/tasks/{id}/chat/status` |
| 240 | POST | `/api/tasks/{id}/chat/stop` |
| 241 | GET | `/api/tasks/{id}/constraints` |
| 242 | POST | `/api/tasks/{id}/constraints` |
| 243 | DELETE | `/api/tasks/{id}/constraints/{cid}` |
| 244 | PATCH | `/api/tasks/{id}/constraints/{cid}` |
| 245 | POST | `/api/tasks/{id}/control` |
| 246 | GET | `/api/tasks/{id}/coverage` |
| 247 | GET | `/api/tasks/{id}/coverage-graph` |
| 248 | GET | `/api/tasks/{id}/credentials` |
| 249 | POST | `/api/tasks/{id}/credentials` |
| 250 | DELETE | `/api/tasks/{id}/credentials/{cid}` |
| 251 | GET | `/api/tasks/{id}/cve-intel` |
| 252 | GET | `/api/tasks/{id}/cve-matches` |
| 253 | GET | `/api/tasks/{id}/detections` |
| 254 | GET | `/api/tasks/{id}/detections/coverage` |
| 255 | POST | `/api/tasks/{id}/detections/evaluate` |
| 256 | GET | `/api/tasks/{id}/detections/queries` |
| 257 | POST | `/api/tasks/{id}/detections/query` |
| 258 | GET | `/api/tasks/{id}/execution` |
| 259 | POST | `/api/tasks/{id}/execution/approve` |
| 260 | POST | `/api/tasks/{id}/execution/cancel` |
| 261 | GET | `/api/tasks/{id}/execution/events` |
| 262 | GET | `/api/tasks/{id}/execution/history` |
| 263 | GET | `/api/tasks/{id}/execution/limits` |
| 264 | PUT | `/api/tasks/{id}/execution/limits` |
| 265 | POST | `/api/tasks/{id}/execution/pause` |
| 266 | POST | `/api/tasks/{id}/execution/resume` |
| 267 | POST | `/api/tasks/{id}/execution/start` |
| 268 | GET | `/api/tasks/{id}/findings/{finding_id}/remediation` |
| 269 | POST | `/api/tasks/{id}/findings/{finding_id}/remediation` |
| 270 | POST | `/api/tasks/{id}/findings/{finding_id}/remediation/verify` |
| 271 | POST | `/api/tasks/{id}/findings/{finding_id}/retests` |
| 272 | POST | `/api/tasks/{id}/findings/{finding_id}/verify` |
| 273 | GET | `/api/tasks/{id}/fix-plan` |
| 274 | GET | `/api/tasks/{id}/goals` |
| 275 | POST | `/api/tasks/{id}/goals` |
| 276 | DELETE | `/api/tasks/{id}/goals/{gid}` |
| 277 | PATCH | `/api/tasks/{id}/goals/{gid}` |
| 278 | GET | `/api/tasks/{id}/graph` |
| 279 | GET | `/api/tasks/{id}/graph/events` |
| 280 | GET | `/api/tasks/{id}/graph/export` |
| 281 | POST | `/api/tasks/{id}/graph/ingest` |
| 282 | GET | `/api/tasks/{id}/graph/{stableID...}` |
| 283 | GET | `/api/tasks/{id}/http-sequences` |
| 284 | POST | `/api/tasks/{id}/http-sequences` |
| 285 | DELETE | `/api/tasks/{id}/http-sequences/{seq}` |
| 286 | GET | `/api/tasks/{id}/http-sequences/{seq}` |
| 287 | POST | `/api/tasks/{id}/http-sequences/{seq}/run` |
| 288 | GET | `/api/tasks/{id}/intelligence` |
| 289 | POST | `/api/tasks/{id}/intelligence/refresh` |
| 290 | GET | `/api/tasks/{id}/intent-assets` |
| 291 | POST | `/api/tasks/{id}/intents/rerun-blocked` |
| 292 | POST | `/api/tasks/{id}/intents/{iid}/control` |
| 293 | POST | `/api/tasks/{id}/intents/{iid}/messages` |
| 294 | POST | `/api/tasks/{id}/intents/{iid}/rerun` |
| 295 | GET | `/api/tasks/{id}/intercept-rules` |
| 296 | POST | `/api/tasks/{id}/intercept-rules` |
| 297 | DELETE | `/api/tasks/{id}/intercept-rules/{rid}` |
| 298 | PUT | `/api/tasks/{id}/intercept-rules/{rid}` |
| 299 | POST | `/api/tasks/{id}/intercept-rules/{rid}/toggle` |
| 300 | GET | `/api/tasks/{id}/knowledge` |
| 301 | GET | `/api/tasks/{id}/lessons` |
| 302 | POST | `/api/tasks/{id}/lessons/extract` |
| 303 | PUT | `/api/tasks/{id}/llm` |
| 304 | GET | `/api/tasks/{id}/llm/resolution` |
| 305 | GET | `/api/tasks/{id}/operations` |
| 306 | GET | `/api/tasks/{id}/operations/{job}` |
| 307 | POST | `/api/tasks/{id}/operations/{job}/cancel` |
| 308 | GET | `/api/tasks/{id}/outcome` |
| 309 | GET | `/api/tasks/{id}/remediation` |
| 310 | GET | `/api/tasks/{id}/remediation/timeline` |
| 311 | GET | `/api/tasks/{id}/retests` |
| 312 | GET | `/api/tasks/{id}/retests/{retest_id}` |
| 313 | POST | `/api/tasks/{id}/retests/{retest_id}/cancel` |
| 314 | POST | `/api/tasks/{id}/retests/{retest_id}/reschedule` |
| 315 | POST | `/api/tasks/{id}/retests/{retest_id}/run` |
| 316 | POST | `/api/tasks/{id}/scans` |
| 317 | GET | `/api/tasks/{id}/scope` |
| 318 | POST | `/api/tasks/{id}/scope` |
| 319 | DELETE | `/api/tasks/{id}/scope/{sid}` |
| 320 | GET | `/api/tasks/{id}/strategy` |
| 321 | POST | `/api/tasks/{id}/strategy/approve` |
| 322 | POST | `/api/tasks/{id}/strategy/control` |
| 323 | GET | `/api/tasks/{id}/strategy/decisions` |
| 324 | POST | `/api/tasks/{id}/strategy/generate` |
| 325 | GET | `/api/tasks/{id}/strategy/history` |
| 326 | GET | `/api/tasks/{id}/strategy/intelligence` |
| 327 | POST | `/api/tasks/{id}/strategy/refresh` |
| 328 | GET | `/api/tasks/{id}/target-pins` |
| 329 | POST | `/api/tasks/{id}/target-pins/{pid}/revoke` |
| 330 | GET | `/api/tokens/conversations` |
| 331 | GET | `/api/tokens/daily` |
| 332 | GET | `/api/tokens/usage` |
| 333 | GET | `/api/tools` |
| 334 | POST | `/api/tools/custom` |
| 335 | POST | `/api/tools/custom/test` |
| 336 | DELETE | `/api/tools/custom/{key}` |
| 337 | PUT | `/api/tools/custom/{key}` |
| 338 | PUT | `/api/tools/{key}` |
| 339 | POST | `/api/tools/{key}/reset` |
| 340 | DELETE | `/api/traffic` |
| 341 | GET | `/api/traffic` |
| 342 | DELETE | `/api/traffic/all` |
| 343 | GET | `/api/traffic/blob` |
| 344 | GET | `/api/traffic/exchange` |
| 345 | GET | `/api/traffic/export/har` |
| 346 | DELETE | `/api/traffic/hosts` |
| 347 | GET | `/api/traffic/hosts` |
| 348 | POST | `/api/traffic/import/har` |
| 349 | POST | `/api/traffic/ingest` |
| 350 | POST | `/api/traffic/replay` |
| 351 | GET | `/api/traffic/rewrite-rules` |
| 352 | POST | `/api/traffic/rewrite-rules` |
| 353 | DELETE | `/api/traffic/rewrite-rules/{id}` |
| 354 | PUT | `/api/traffic/rewrite-rules/{id}` |
| 355 | POST | `/api/traffic/rewrite-rules/{id}/toggle` |
| 356 | GET | `/api/traffic/stream` |
| 357 | DELETE | `/api/triggers/{id}` |
| 358 | PATCH | `/api/triggers/{id}` |
| 359 | GET | `/api/users` |
| 360 | GET | `/api/users/pending-count` |
| 361 | POST | `/api/users/{id}/approve` |
| 362 | POST | `/api/users/{id}/disable` |
| 363 | POST | `/api/users/{id}/password` |
| 364 | POST | `/api/users/{id}/role` |
| 365 | GET | `/api/verification/adapters` |
| 366 | POST | `/api/verification/selftest` |
| 367 | POST | `/api/visibility/skill/toggle` |
| 368 | GET | `/api/visibility/skill/{name}` |
| 369 | POST | `/api/visibility/toggle` |
| 370 | GET | `/api/visibility/{kind}/{id}` |
| 371 | DELETE | `/api/workspace/delete` |
| 372 | GET | `/api/workspace/download` |
| 373 | GET | `/api/workspace/list` |
| 374 | POST | `/api/workspace/mkdir` |
| 375 | GET | `/api/workspace/read` |
| 376 | POST | `/api/workspace/upload` |
| 377 | POST | `/api/workspace/write` |

<!-- APPENDIX-GENERATED: page-api-trace -->

| # | Page route | Page source | Traced `api.*` methods |
|---:|---|---|---|
| 1 | `/forgot` | `web/src/app/(auth)/forgot/page.tsx` | `forgotPassword`, `operation` |
| 2 | `/login` | `web/src/app/(auth)/login/page.tsx` | `authStatus`, `login`, `operation` |
| 3 | `/register` | `web/src/app/(auth)/register/page.tsx` | `operation`, `register` |
| 4 | `/reset` | `web/src/app/(auth)/reset/page.tsx` | `operation`, `resetPassword`, `validateResetToken` |
| 5 | `/setup` | `web/src/app/(auth)/setup/page.tsx` | `authStatus`, `initPassword`, `operation` |
| 6 | `/(external)` | `web/src/app/(external)/page.tsx` | — (no direct traced method; see narrative for raw fetch/EventSource or child-only behavior) |
| 7 | `/chat` | `web/src/app/(main)/chat/page.tsx` | `activityDetail`, `agents`, `chatMentions`, `chatUpload`, `conversationHistory`, `conversationMessages`, `conversationMsgDetail`, `conversations`, `createConversation`, `deleteConversation`, `deleteConversations`, `interceptAlwaysAllow`, `interceptBatchDecide`, `interceptDecide`, `interceptDetail`, `interceptExecution`, `interceptGetOne`, `interceptHistoryPage`, `interceptPending`, `interceptTaskPage`, `llmProfiles`, `operation`, `pinConversation`, `renameConversation`, `sendConversationMessage`, `stopConversation`, `updateConversationProfile` |
| 8 | `/dashboard` | `web/src/app/(main)/dashboard/page.tsx` | `activity`, `agents`, `assetCounts`, `conversationTokens`, `findings`, `interceptPending`, `llmProfiles`, `mcpServers`, `operation`, `settings`, `skills`, `stats`, `tasks`, `tokenStats`, `tools`, `traffic`, `usageStats` |
| 9 | `/function/ai-usage` | `web/src/app/(main)/function/ai-usage/page.tsx` | `operation`, `taskBudget`, `tasks`, `tokensByModel`, `usageStats` |
| 10 | `/function/assets` | `web/src/app/(main)/function/assets/page.tsx` | `addCompanyScope`, `assetCounts`, `assets`, `companies`, `createCompany`, `deleteAssets`, `deleteCompany`, `operation`, `searchAssets`, `updateCompanyScope` |
| 11 | `/function/attack-graph` | `web/src/app/(main)/function/attack-graph/page.tsx` | `operation`, `refreshTaskAttackPaths`, `taskAttackGraph`, `taskGraph`, `taskGraphEntity`, `taskGraphExport`, `tasks` |
| 12 | `/function/commands` | `web/src/app/(main)/function/commands/page.tsx` | `commandStats`, `commands`, `operation` |
| 13 | `/function/cve-knowledge` | `web/src/app/(main)/function/cve-knowledge/page.tsx` | `cveExploitStatus`, `cveExploitSyncNow`, `cveExploits`, `cveKnowledge`, `cveKnowledgeEntry`, `intelStatus`, `intelSync`, `knowledgeSearch`, `knowledgeStats`, `nvdEntry`, `nvdList`, `operation`, `taskCVEIntel`, `taskCVEMatches` |
| 14 | `/function/dependencies` | `web/src/app/(main)/function/dependencies/page.tsx` | `cancelOperation`, `exportFindings`, `findingsPage`, `operation`, `startScanOperation`, `tasks` |
| 15 | `/function/findings/detail` | `web/src/app/(main)/function/findings/detail/page.tsx` | `bindFindingTraffic`, `cancelOperation`, `downloadFindingTrafficBody`, `editFindingTraffic`, `findingRetests`, `findingTraffic`, `findingTrafficBody`, `findingTrafficDetail`, `findingVerifications`, `findings`, `getFinding`, `operation`, `orderFindingTraffic`, `removeFindingTraffic`, `setFindingReportState`, `setFindingSeverity`, `setFindingStatus`, `startFindingRetest`, `tasks`, `traffic`, `trafficExchange`, `verifyFindingOperation` |
| 16 | `/function/findings` | `web/src/app/(main)/function/findings/page.tsx` | `activeFindingRetests`, `bulkSetFindingReportState`, `bulkSetFindingStatus`, `deepenFinding`, `deleteFinding`, `exportFindings`, `findingAssetTree`, `findingGroups`, `findingStats`, `findingsPage`, `getFinding`, `operation`, `setFindingReportState`, `setFindingStatus`, `startFindingRetest`, `updateFinding` |
| 17 | `/function/fix-planner` | `web/src/app/(main)/function/fix-planner/page.tsx` | `operation`, `taskFixPlan`, `tasks` |
| 18 | `/function/http-sequences` | `web/src/app/(main)/function/http-sequences/page.tsx` | `cancelOperation`, `commands`, `createHTTPSequence`, `deleteHTTPSequence`, `httpSequence`, `httpSequences`, `operation`, `runHTTPSequence`, `tasks` |
| 19 | `/function/llm-records` | `web/src/app/(main)/function/llm-records/page.tsx` | `llmRecordDetail`, `llmRecords`, `llmRecordsDeleteTask`, `llmTasks`, `operation`, `setSettings`, `settings` |
| 20 | `/function/secrets` | `web/src/app/(main)/function/secrets/page.tsx` | `cancelOperation`, `exportFindings`, `findingsPage`, `operation`, `startScanOperation`, `tasks` |
| 21 | `/function/strategy` | `web/src/app/(main)/function/strategy/page.tsx` | `approveExecution`, `approveStrategyAction`, `cancelExecution`, `controlStrategy`, `effectiveConfig`, `execution`, `executionEvents`, `executionHistory`, `generateStrategy`, `operation`, `pauseExecution`, `refreshStrategy`, `resumeExecution`, `startExecution`, `strategy`, `strategyDecisions`, `strategyHistory`, `tasks`, `updateExecutionLimits` |
| 22 | `/function/sync` | `web/src/app/(main)/function/sync/page.tsx` | `operation`, `ssDatasource`, `ssProjects`, `ssStatus`, `ssSync`, `ssTasks` |
| 23 | `/function/tasks/detail` | `web/src/app/(main)/function/tasks/detail/page.tsx` | `agents`, `archiveTask`, `controlTask`, `interceptTask`, `llmProfiles`, `operation`, `refreshTaskAttackPaths`, `stats`, `task`, `taskAttackGraph`, `taskFixPlan`, `taskGraph`, `taskGraphEntity`, `taskGraphExport`, `updateTaskLLMProfiles` |
| 24 | `/function/tasks` | `web/src/app/(main)/function/tasks/page.tsx` | `agents`, `archiveTask`, `archiveTasks`, `chatUpload`, `companies`, `controlTask`, `controlTasksBatch`, `createTask`, `createTaskCategory`, `createTaskTemplate`, `deleteTask`, `deleteTaskArchive`, `deleteTaskArchives`, `deleteTaskCategory`, `deleteTaskTemplate`, `llmProfiles`, `operation`, `pinTask`, `renameTask`, `renameTaskCategory`, `restoreTaskArchive`, `restoreTaskArchives`, `setSettings`, `settings`, `taskArchive`, `taskArchives`, `taskCategories`, `taskTemplates`, `tasks`, `updateTaskCategory`, `updateTaskTemplate`, `updateTasksCategory` |
| 25 | `/function/traffic` | `web/src/app/(main)/function/traffic/page.tsx` | `bindFindingTraffic`, `findingsPage`, `operation`, `traffic`, `trafficDeleteAll`, `trafficDeleteHost`, `trafficDeleteHosts`, `trafficExchange`, `trafficExportHAR`, `trafficHosts`, `trafficImportHAR` |
| 26 | `/function/validation` | `web/src/app/(main)/function/validation/page.tsx` | `cancelRetest`, `checkDetectionConnectorHealth`, `createRetest`, `detectionConnectors`, `evaluateTaskDetection`, `findingRemediation`, `operation`, `queryTaskDetection`, `refreshTaskAttackPaths`, `refreshTaskIntelligence`, `rescheduleRetest`, `runRetest`, `saveDetectionConnector`, `saveDetectionConnectorCredentials`, `taskAttackPathEvents`, `taskAttackPaths`, `taskDetectionQueries`, `taskDetections`, `taskIntelligence`, `taskRemediation`, `taskRetests`, `tasks`, `transitionRemediation`, `verificationAdapters`, `verificationSelfTest`, `verifyRemediation` |
| 27 | `/function/verification` | `web/src/app/(main)/function/verification/page.tsx` | `cancelOperation`, `findingVerifications`, `findings`, `operation`, `tasks`, `verifyFindingOperation` |
| 28 | `/function/workspace` | `web/src/app/(main)/function/workspace/page.tsx` | `operation`, `workspaceDelete`, `workspaceDownload`, `workspaceList`, `workspaceMkdir`, `workspaceRead`, `workspaceUpload`, `workspaceWrite` |
| 29 | `/system/advanced-tools` | `web/src/app/(main)/system/advanced-tools/page.tsx` | `advancedPlan`, `advancedRun`, `advancedRuns`, `advancedToolHealth`, `advancedTools`, `cancelAdvancedRun`, `controlTask`, `effectiveConfig`, `operation`, `runAdvancedTool`, `starkillerLaunch`, `tasks`, `updateAdvancedTool` |
| 30 | `/system/agents/detail` | `web/src/app/(main)/system/agents/detail/page.tsx` | `agentTriggers`, `createTrigger`, `deleteTrigger`, `getAgent`, `mcpServers`, `operation`, `previewAgentPrompt`, `resetAgentPrompt`, `resetAgentTaskTimeoutWrapup`, `resetAgentWrapup`, `saveAgentConfig`, `saveAgentPrompt`, `saveAgentTaskTimeoutWrapup`, `saveAgentWrapup`, `saveTool`, `setAgentVisibility`, `settings`, `skills`, `tools`, `updateTrigger` |
| 31 | `/system/agents` | `web/src/app/(main)/system/agents/page.tsx` | `agentTriggers`, `agents`, `createAgent`, `createTrigger`, `deleteAgent`, `deleteTrigger`, `getAgent`, `mcpServers`, `operation`, `previewAgentPrompt`, `resetAgentPrompt`, `resetAgentTaskTimeoutWrapup`, `resetAgentWrapup`, `saveAgentConfig`, `saveAgentPrompt`, `saveAgentTaskTimeoutWrapup`, `saveAgentWrapup`, `saveTool`, `setAgentVisibility`, `settings`, `skills`, `tools`, `updateTrigger` |
| 32 | `/system/intercept/approvals` | `web/src/app/(main)/system/intercept/approvals/page.tsx` | `interceptAlwaysAllow`, `interceptBatchDecide`, `interceptDecide`, `interceptDetail`, `interceptExecution`, `interceptHistoryPage`, `interceptPending`, `interceptTaskPage`, `operation` |
| 33 | `/system/intercept/assets` | `web/src/app/(main)/system/intercept/assets/page.tsx` | `assetInterceptRules`, `createAssetInterceptRule`, `deleteAssetInterceptRule`, `operation`, `toggleAssetInterceptRule`, `updateAssetInterceptRule` |
| 34 | `/system/intercept` | `web/src/app/(main)/system/intercept/page.tsx` | `createInterceptRule`, `deleteInterceptRule`, `interceptGetJudgeConfig`, `interceptGetToolConfig`, `interceptJudgeUsage`, `interceptRules`, `interceptSetJudgeConfig`, `interceptSetToolConfig`, `llmProfiles`, `operation`, `toggleInterceptRule`, `tools`, `updateInterceptRule` |
| 35 | `/system/llm` | `web/src/app/(main)/system/llm/page.tsx` | `activateLLMProfile`, `deleteLLMProfile`, `fetchLLMModels`, `llmPool`, `llmProfiles`, `operation`, `resetLLMPool`, `saveLLMProfile`, `setSettings`, `testLLM` |
| 36 | `/system/logs` | `web/src/app/(main)/system/logs/page.tsx` | `operation` |
| 37 | `/system/mcp` | `web/src/app/(main)/system/mcp/page.tsx` | `agents`, `deleteMcpServer`, `mcpServers`, `mcpTools`, `operation`, `refreshMcpServer`, `resourceVisibility`, `saveMcpServer`, `toggleVisibility` |
| 38 | `/system/notify` | `web/src/app/(main)/system/notify/page.tsx` | `notifyChannels`, `notifyCreateChannel`, `notifyDeleteChannel`, `notifyMeta`, `notifyTestChannel`, `notifyUpdateChannel`, `operation`, `setSettings`, `settings` |
| 39 | `/system/settings` | `web/src/app/(main)/system/settings/page.tsx` | `detectPython`, `operation`, `setSettings`, `settings`, `testWebSearch` |
| 40 | `/system/skills` | `web/src/app/(main)/system/skills/page.tsx` | `agents`, `createSkill`, `createSkillDir`, `deleteSkill`, `deleteSkillPath`, `mcpServers`, `missingSkills`, `operation`, `readSkillFile`, `skillUsage`, `skillVisibility`, `skills`, `toggleSkillVisibility`, `updateSkillMeta`, `uploadSkill`, `writeSkillFile` |
| 41 | `/system/tools` | `web/src/app/(main)/system/tools/page.tsx` | `agents`, `createCustomTool`, `deleteCustomTool`, `operation`, `resetTool`, `saveTool`, `settings`, `testCustomTool`, `tools`, `updateCustomTool` |
| 42 | `/system/users` | `web/src/app/(main)/system/users/page.tsx` | `approveUser`, `disableUser`, `operation`, `resetUserPassword`, `setUserRole`, `users` |
