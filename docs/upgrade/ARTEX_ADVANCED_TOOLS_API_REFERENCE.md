# DEVNOX HUNTER Advanced Tools — API Reference

Scope: the HTTP API and agent-tool contract that expose the fourteen installed
advanced tools/modules. Source of truth:

| Concern | File |
|---|---|
| Routes | [`server/server.go:862-874`](../../server/server.go#L862) (API), [`server/server.go:1130-1138`](../../server/server.go#L1130) (Starkiller static) |
| Handlers, admission, Starkiller tickets | [`server/advanced_tools.go`](../../server/advanced_tools.go) |
| Registry (tools, operations, schemas) | [`advtool/registry.go`](../../advtool/registry.go) |
| Health probe | [`advtool/resolve.go`](../../advtool/resolve.go) |
| Runner, parsers | [`advtool/run.go`](../../advtool/run.go), [`advtool/parse.go`](../../advtool/parse.go) |
| Persistence | [`db/tool_runs.go`](../../db/tool_runs.go), [`db/migrations/0013_advanced_tools.sql`](../../db/migrations/0013_advanced_tools.sql) |
| Agent tool | [`agent/advanced_tool.go`](../../agent/advanced_tool.go) |

All API routes below are registered on the authenticated mux (`api :=
s.cors(s.requireAuth(mux))` at [`server/server.go:1130`](../../server/server.go#L1130)),
so they require the same session/Bearer authentication and CSRF/Origin checks as
the rest of `/api`. There is no query-token exception for these routes.

---

## 1. Endpoint index

| # | Method | Path | Purpose |
|---|---|---|---|
| 1 | GET | `/api/advanced-tools` | Catalog: all tools, resolved config, categories |
| 2 | GET | `/api/advanced-tools/{tool}` | One tool view |
| 3 | PUT | `/api/advanced-tools/{tool}` | Enable/disable and set allow-listed config |
| 4 | GET | `/api/advanced-tools/{tool}/health` | Probe binary/version/assets/capabilities |
| 5 | POST | `/api/advanced-tools/{tool}/run` | System-scope run (no task) |
| 6 | GET | `/api/advanced-tool-runs` | System-scope run history |
| 7 | GET | `/api/advanced-tool-runs/{run}` | System-scope run detail |
| 8 | POST | `/api/advanced-tool-runs/{run}/cancel` | Cancel a system-scope run |
| 9 | GET | `/api/advanced-tools/starkiller/launch` | Mint a single-use Starkiller ticket |
| 10 | POST | `/api/tasks/{id}/advanced-tools/{tool}/run` | Task-scope run (gate + scope apply) |
| 11 | GET | `/api/tasks/{id}/advanced-tools/runs` | Task-scope run history |
| 12 | GET | `/api/tasks/{id}/advanced-tools/runs/{run}` | Task-scope run detail |
| 13 | POST | `/api/tasks/{id}/advanced-tools/runs/{run}/cancel` | Cancel a task-scope run |
| — | GET | `/starkiller/` | Static Empire GUI (cookie session, not `/api`) |

`{run}` IDs are decimal integers in paths; in JSON they are strings (see §5).

---

## 2. Shared request shape

Every run endpoint accepts the same body ([`server/advanced_tools.go:152-156`](../../server/advanced_tools.go#L152)):

```json
{
  "operation": "scan",
  "input": { "target": "example.com" },
  "authorize": false
}
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `operation` | string | yes | Operation ID from the tool's `operations` array |
| `input` | object | yes | Operation-specific object validated against the tool's JSON Schema |
| `authorize` | bool | only for `requires_authorization` ops | Explicit operator consent (hydra) |

Limits: body ≤ 256 KiB (`advancedRequestLimit`); `PUT` config body ≤ 32 KiB,
≤ 32 keys, each value ≤ 2048 bytes, no NUL/CR/LF.

`input` is validated strictly: unknown keys are rejected, and paths are
confined (see §6).

---

## 3. Catalog and configuration

### 3.1 `GET /api/advanced-tools`

Response 200:

```json
{
  "tools": [ { /* tool view, see below */ } ],
  "categories": [
    "Vulnerability Scanning & Intelligence",
    "API & Web Security",
    "Network & Authentication Testing",
    "Binary & Reverse Engineering",
    "Advanced Exploitation & Adversary Emulation"
  ],
  "notes": [
    "All tools are enabled by default: enabled means installed, discoverable and configurable.",
    "No exploit, payload, listener or session operation is exposed.",
    "hydra runs only from the dashboard with explicit authorization; agent dispatch is refused."
  ]
}
```

Tool view = the registry `Tool` JSON plus the persisted state
([`server/advanced_tools.go:359-382`](../../server/advanced_tools.go#L359)):

| Field | Notes |
|---|---|
| `id`, `name`, `category`, `vendor`, `description`, `license`, `docs` | Registry metadata |
| `pinned_version`, `binary`, `default_enabled`, `privileged` | Build facts |
| `asset_dirs[]` | `key`, `label`, `env`, `default_path`, `config_key`, `required` |
| `config_fields[]` | `key`, `label`, `description`, `default`, `secret` |
| `operations[]` | `id`, `title`, `description`, `kind`, `timeout_seconds`, `requires_authorization`, `requires_privilege`, `agent_allowed`, `schema` |
| `notes[]` | Tool-specific boundary notes (e.g. "no sessions", masscan CAP_NET_RAW) |
| `enabled` | Persisted enable flag (seeded true for all 14) |
| `config` | Effective config; secret fields render as `"[stored]"` |
| `updated_by`, `updated_at` | Present when a `tool_modules` row exists |

Operation `kind`: `network` (task + gate required), `local` (file/asset reads),
`token` (offline token analysis), `status` (installation state only).

### 3.2 `GET /api/advanced-tools/{tool}`

200 → one tool view. 404 `unknown tool`.

### 3.3 `PUT /api/advanced-tools/{tool}`

Request:

```json
{ "enabled": true, "config": { "binary_path": "/usr/local/bin/nuclei" } }
```

Both members optional. Only keys listed in the tool's `config_fields` are
accepted; anything else is 400. Response 200 → refreshed tool view. Errors:
400 (unknown key, too long, invalid chars, >32 keys, bad body), 404 unknown
tool, 500 persistence failure. The update records the authenticated principal
(`s.approver(r)`) in `tool_modules.updated_by`.

### 3.4 `GET /api/advanced-tools/{tool}/health`

200 ([`advtool/resolve.go:73-85`](../../advtool/resolve.go#L73)):

```json
{
  "enabled": true,
  "health": {
    "tool_id": "nuclei_templates",
    "available": true,
    "binary": "nuclei",
    "binary_path": "/usr/local/bin/nuclei",
    "version": "v10.5.2",
    "version_source": "reported",
    "assets": [
      { "key": "templates", "label": "Nuclei templates", "path": "/opt/nuclei-templates", "available": true, "entries": 41 }
    ],
    "capabilities": ["CapEff has CAP_NET_RAW"],
    "limitations": ["..."],
    "checked_at": "2026-11-21T12:00:00Z"
  }
}
```

`version_source` is `reported` (binary answered `--version`) or `pinned`
(read from `VersionFile` fallback; a probe failure is then suppressed). 404
unknown tool. A probe failure is reported in `health.error` with 200, not as a
transport error.

---

## 4. Running operations

### 4.1 Admission order

Both run routes call `admitAdvancedRun`
([`server/advanced_tools.go:246-284`](../../server/advanced_tools.go#L246)). Checks
run in this order, and the first failure wins:

1. `tool find` → 400 `unknown tool` (InputError)
2. `operation find` → 400
3. tool enabled (persisted) → task route 403, system route 409
4. `requires_authorization && !authorize` → 403 / 409
5. network operation without a task (system route only) → 409
6. network operation: target gate + scope for every declared URL/host → 403
7. input plan/validation (schema, path confinement) → 400 (InputError)
8. dedup key lookup; if an identical run is active, return it
9. persist `tool_runs` row (status `queued`)

Only after `created` does the route launch the run. Policy failures therefore
never write a row and never start a process.

`RequiresPrivilege` (masscan) is additionally enforced inside the runner
([`advtool/run.go:131`](../../advtool/run.go#L131)): without CAP_NET_RAW the run is
persisted with status `rejected` and note `privilege_required: ...`, rather than
being refused pre-admission. This keeps the reason visible in history.

### 4.2 `POST /api/tasks/{id}/advanced-tools/{tool}/run`

- 404 unknown task/tool
- 400 invalid body or `InputError`
- 403 policy refusal (disabled, authorization missing, gate/scope denial)
- 202 with a new run, or 200 with the existing run when deduplicated

Response body:

```json
{ "run": { /* §5 */ }, "deduplicated": false }
```

Task-scope runs pass the target's gate for each host they touch and execute with
the task run directory as working directory. Results are observations; no
finding is created.

### 4.3 `POST /api/advanced-tools/{tool}/run`

Same, but task is `nil`. Only non-network operations are admissible. A network
operation returns 409. `input.authorize` is honoured for hydra in system scope
(the request already passed authentication), but no target gate exists to
approve the target, so any network op is refused first.

### 4.4 Run history

`GET /api/tasks/{id}/advanced-tools/runs?tool=&limit=` and
`GET /api/advanced-tool-runs?tool=&limit=`

- `tool` optional filter; `limit` default 50.
- 200 `{ "runs": [ §5, ... ] }`, newest first.
- System route lists rows with `task_id` null.

`GET .../runs/{run}` → 200 `{ "run": §5 }`, 404 when not found **for that
scope** (`GetTaskToolRun` scopes by task; the system getter is global).

### 4.5 Cancellation

`POST /api/tasks/{id}/advanced-tools/runs/{run}/cancel` and
`POST /api/advanced-tool-runs/{run}/cancel`

- If the run is active in-process, the registered cancel func is invoked
  (process context cancelled).
- `db.CancelToolRun` marks the row `cancelled`; a late `FinishToolRun` cannot
  resurrect it because `FinishToolRun` only updates `queued`/`running` rows.
- 200 `{ "run": §5 }`, 404 unknown run, 500 persistence failure.

---

## 5. Run object

JSON shape ([`db/tool_runs.go:33-56`](../../db/tool_runs.go#L33)); IDs are strings
to avoid 53-bit overflow in JavaScript:

```json
{
  "id": "42",
  "tool_id": "nuclei_templates",
  "operation": "scan",
  "task_id": 7,
  "source": "dashboard",
  "status": "completed",
  "target": "https://example.com",
  "parser": "nuclei",
  "command": ["nuclei", "-u", "https://example.com", "-t", "/opt/nuclei-templates", "-jsonl", "-silent"],
  "summary": { "findings": 0, "scanned": 1 },
  "observations": [
    { "type": "template_match", "severity": "high", "name": "..." }
  ],
  "stdout": "…", "stderr": "…",
  "exit_code": 0,
  "duration_ms": 8421,
  "note": "",
  "error": "",
  "requested_by": "admin",
  "created_at": "2026-11-21T12:00:00Z",
  "started_at": "2026-11-21T12:00:00Z",
  "completed_at": "2026-11-21T12:00:08Z"
}
```

| Field | Notes |
|---|---|
| `source` | `dashboard`, `system`, or `agent` |
| `status` | `queued`, `running`, `completed`, `failed`, `rejected`, `cancelled` |
| `command` | argv array actually executed (no shell) |
| `summary` / `observations` | Parser output, capped at 128 KiB each (larger becomes `{"truncated": true, "bytes": n}`) |
| `stdout` / `stderr` / `note` / `error` | Bounded, redacted text |
| `exit_code` | Omitted when not set (introspection/status ops) |
| `dedup_key` | Never serialized; internal only |

Redaction: passwords (hydra), token material (jwt), and configured secrets never
appear in stored stdout/stderr/command.

---

## 6. Input validation and confinement

`advtool.Plan` validates each operation against its JSON Schema and builds the
argv array. Additional rules:

- No shell is used; `command` is an argv slice.
- File inputs (ghidra) must resolve inside the task workspace; symlink escapes
  are rejected.
- Target strings for network operations are re-checked by the server's gate
  before planning, and again by the gate-bound proxy/egress rules when the tool
  uses the configured proxy.
- Enum/number bounds (e.g. masscan `rate` 100–10000) are enforced by schema.

Failed validation returns 400 and creates no run.

---

## 7. Dedup semantics

`advDedupKey = first 8 bytes (hex) of sha256(toolID + "|" + operation + "|" + canonical(input))`.

A partial unique index on `tool_runs` covers active statuses (`queued`,
`running`); a duplicate admission returns the existing row (`deduplicated:
true`, HTTP 200) instead of starting a second process. Once the run reaches a
terminal state, the same input may be submitted again.

---

## 8. Starkiller launch flow

1. `GET /api/advanced-tools/starkiller/launch` (authenticated)
   - 409 if the tool is disabled or `dist_dir` is not a directory.
   - 200 `{ "url": "/starkiller/?ticket=<hex>", "expires_in_seconds": 90 }`.
2. The browser opens the URL. `/starkiller/` consumes the ticket (single use,
   90 s TTL), mints a session and sets an `HttpOnly` cookie `artex_sk`
   (2 h TTL), then redirects to the GUI without the ticket.
3. `GET /starkiller` (no trailing slash) redirects to `/starkiller/`.

The ticket never authenticates the API; the GUI is static and makes no
privileged calls on the operator's behalf. No token is stored in the URL after
the first redirect.

---

## 9. Agent contract — `advanced_tool`

Registered for the planner/worker tool sets. Input
([`agent/advanced_tool.go:59-64`](../../agent/advanced_tool.go#L59)):

```json
{ "action": "list | health | run", "tool": "<id>", "operation": "<id>", "input": { } }
```

| Action | Behaviour |
|---|---|
| `list` | Same catalog as `GET /api/advanced-tools` (secrets masked) |
| `health` | Same as the health endpoint |
| `run` | Synchronous: admits, runs, persists and returns the stored run |

Agent restrictions (enforced in the tool **and** again in the server):

- `!operation.agent_allowed || operation.requires_authorization` → tool error;
  hydra is therefore never runnable by an agent.
- `run` requires a task context; the run passes the same gate and scope checks.
- Policy refusals surface as `rejected` runs / tool errors, never as findings.
- The model is told results are observations and must use `report_finding` for
  confirmed issues.

Returned value: `{ "run": §5 }`, or `{ "run_id", "status", "summary",
"observations", "note", "error" }` if the row could not be re-read.

---

## 10. Database tables

Migration `0013_advanced_tools.sql` (additive):

### `tool_modules`

| Column | Type | Notes |
|---|---|---|
| `tool_id` | text PK | Registry ID |
| `enabled` | boolean | Seeded `true` for all fourteen tools |
| `config` | jsonb | Allow-listed keys; secrets stored here (at-rest encryption applies to the DB) |
| `updated_by` | text | Principal from the request |
| `updated_at` | timestamptz | |

Seed uses `ON CONFLICT (tool_id) DO NOTHING`, so re-running never overwrites an
operator's choice.

### `tool_runs`

Columns map 1:1 to §5. `task_id` is nullable (system runs). A partial unique
index on `(dedup_key)` where status is active provides dedup. Status is checked
against the `ValidToolRunStatus` set in Go.

---

## 11. Error conventions

| Status | Meaning |
|---|---|
| 400 | Bad JSON, unknown/extra input key, schema violation, path escape, bad config |
| 403 | Policy: disabled tool, missing authorization, gate/scope denial (task route) |
| 404 | Unknown tool, task, or run (scoped) |
| 409 | System route policy refusal; Starkiller disabled/missing build |
| 500 | Persistence failure |

Body: `{"error": "..."}` (`writeErr`). Policy messages are stable enough for the
UI to display verbatim (e.g. `privilege_required: ...` is a run note, not an
error status).

---

## 12. Verification status

| Check | Status |
|---|---|
| Route registration matches handlers | PASS (source read) |
| Admission order and status codes | PASS (`TestAdvancedToolRunPolicyRefusals`, `TestAdvancedToolsRequireAuth`) |
| Catalog seeds all 14 tools enabled | PASS (`TestAdvancedToolsCatalogDefaultsEnabled`) |
| Config validation | PASS (`TestAdvancedToolConfigValidation`) |
| Synchronous agent refusal of operator-only ops | PASS (`TestAdvancedAgentInterfaceRefusesOperatorOnly`) |
| Starkiller ticket → session flow | PASS (`TestStarkillerLaunchTicketAndSession`) |
| Token decode run end-to-end via API | PASS (`TestAdvancedToolJWTDecodeRun`) |
| Live network runs with real binaries | **NOT RUN** — no Docker on the host |
| Real penetration test | **NOT RUN** — not performed |

---

## Roman Urdu khulasa

- Ye document advanced-tools ke tamam 13 API endpoints, request/response shapes,
  error codes, admission policy order, agent `advanced_tool` contract aur DB
  tables ki reference hai.
- Har run pehle policy se guzarta hai: tool enabled ho, operation mojood ho,
  network op ke liye task + target gate ho, hydra ke liye `authorize=true` ho;
  phir input validate hota hai aur run DB me save hone ke baad start hota hai.
- Hydra sirf dashboard se chalta hai; agent dispatch do jagah se refuse hota hai.
- Starkiller ek 90-second single-use ticket aur 2-ghante HttpOnly cookie se
  serve hota hai; URL me token nahi rehta.
- API aur agent tests PASS hain; asli binaries ke sath live runs **NOT RUN**
  hain kyunki is machine par Docker mojood nahi.
