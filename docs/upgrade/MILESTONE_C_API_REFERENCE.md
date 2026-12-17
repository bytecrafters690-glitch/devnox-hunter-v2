# DEVNOX HUNTER — Controlled Autonomous Execution Engine

## API Reference (Milestone C)

Date: 2026-11-22
Baseline commit: `e01c41e`
Implementation: `server/execution_api.go`, `server/execution.go`
Architecture: `MILESTONE_C_EXECUTION_ARCHITECTURE.md`

---

## 1. Conventions

- **Base path**: `/api/tasks/{id}/execution` where `{id}` is the task id.
- **Authentication**: the same session JWT as every other dashboard route (`Authorization: Bearer …` or `artex_token` cookie). Query-string tokens are not accepted. All ten routes are registered inside the authenticated mux; an unauthenticated call is rejected by the existing middleware before a handler runs (covered by `TestExecutionAPIRequiresAuthentication`).
- **Actor**: the `sub` claim of the session token is recorded as `authorized_by` on start and in event details for approve/resume/cancel.
- **Campaign scoping**: campaign ids are global, but every handler resolves the campaign *through this task*. A campaign belonging to another task answers `404`.
- **Body cap**: 128 KiB (`http.MaxBytesReader`). An empty body is valid for control routes.
- **Database**: if PostgreSQL is not configured the handler answers `503` with `"the database is not available"`.
- **Errors**: `{"error": "…"}` with status `400`, `404`, `409`, `422` or `500`. State conflicts are `409`.

### Campaign view

Every route that returns a campaign uses one shape (`executionCampaignView`):

```json
{
  "id": 12,
  "task_id": 7,
  "state": "running",
  "mode": "supervised",
  "strategy_version": 3,
  "authorized_by": "operator",
  "authorized_at": "2026-11-22T08:00:00Z",
  "limits": {
    "max_operations": 10, "max_operations_per_version": 5, "max_parallel": 1,
    "max_depth": 8, "max_duration_minutes": 60, "operation_timeout_seconds": 0,
    "max_retries": 1, "max_consecutive_failures": 2, "max_repeated_operations": 0,
    "max_budget": 10
  },
  "usage": {
    "operations": 2, "completed": 1, "failed": 1, "rejected": 0,
    "per_version": {"3": 2}, "attempts": {"testssl/scan": 2},
    "consecutive_failures": 1, "started_at": "2026-11-22T08:00:01Z"
  },
  "remaining_operations": 8,
  "pending_decision": null,
  "last_decision": {"action": "run", "tool_id": "testssl", "operation": "scan", "reason": "…"},
  "current_run_id": 441,
  "stop_reason": "",
  "stop_limit": "",
  "last_error": "",
  "created_by": "operator",
  "created_at": "…", "started_at": "…", "ended_at": null, "updated_at": "…",
  "elapsed_seconds": 42,
  "counts": {"completed": 1, "failed": 1, "rejected": 0, "dispatched": 2, "running": 1}
}
```

`remaining_operations` is `min(max_operations, max_budget) - usage.operations`, floored at 0.

---

## 2. Routes

### GET `/api/tasks/{id}/execution`

Status for the campaign panel. Never mutates.

```json
{
  "task_id": 7,
  "modes": ["supervised", "autonomous"],
  "defaults": { …ExecutionLimits… },
  "campaign": { …campaign view… } | null,
  "active": true,
  "last_campaign": { …campaign view… },   // only when no live campaign
  "strategy_version": 3,
  "strategy_status": "active",
  "plan_unavailable": []                  // skipped plan entries, may be null
}
```

When no campaign is live, `campaign` is `null`, `active` is `false` and `last_campaign` (if any) is the most recent finished campaign. `strategy_version` is `0` when the task has no strategy.

### GET `/api/tasks/{id}/execution/history?limit=N`

Campaign history for the task, newest first. `limit` is optional (database default applies when absent). Response: `{"task_id": 7, "campaigns": [ …campaign views… ], "count": 3}`.

### GET `/api/tasks/{id}/execution/events?campaign=ID&limit=N`

Audit timeline, **newest event first**.

| Query | Meaning |
| --- | --- |
| `campaign` | Optional campaign id. When given it must belong to the task (otherwise `404`) |
| `limit` | Optional row cap |

Response:

```json
{
  "task_id": 7,
  "campaign_id": 12,
  "events": [
    {
      "id": 913, "campaign_id": 12, "task_id": 7,
      "kind": "admission_rejected", "strategy_version": 3,
      "tool_id": "hydra", "operation": "brute",
      "run_id": null, "outcome": "rejected",
      "reason": "this operation is operator-only; the execution engine never dispatches it",
      "detail": {"code": "operator_only"},
      "created_at": "2026-11-22T08:02:11Z"
    }
  ],
  "count": 1
}
```

`reason` is capped at 300 characters; `detail` is at most 64 KiB and must never contain credentials.

### POST `/api/tasks/{id}/execution/start`

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `mode` | `"supervised"` or `"autonomous"` | yes | Dispatch mode; persisted with the campaign |
| `authorize` | `true` | yes | Explicit operator acknowledgement. `false`/absent → `400` |
| `limits` | ExecutionLimits | no | Defaults apply; every value is validated (`422` on failure) |
| `reason` | string | no | Recorded with `campaign_started` |
| `inputs` | object | no | Operator-supplied inputs keyed `"tool/operation"`, held in memory only |

Success: `201`

```json
{
  "task_id": 7,
  "campaign": { …campaign view… },
  "note": "The campaign dispatches only through the normal admission pipeline. Pause or cancel it at any time; the target gate, scope, tool enablement and authorization are re-checked on every operation."
}
```

Failures:

| Status | Condition |
| --- | --- |
| `400` | invalid mode, missing authorization, task not startable (no active strategy, paused/terminal task, campaign not owned) |
| `409` | another campaign is already live for this task |
| `422` | a limit is outside its documented range |

Start never begins an autonomous campaign on its own later: nothing is started at server startup and no campaign is created implicitly.

### POST `/api/tasks/{id}/execution/pause`

Body: `{"campaign": 12, "reason": "…"}` (both optional; the active campaign is used when no id is given).

Allowed from `created`, `ready`, `running`, `waiting_approval`. Success `200` with `{"task_id", "action": "pause", "campaign"}`. An in-flight run is **not** killed; it finishes and is recorded. Conflict (`409`) names the current state.

### POST `/api/tasks/{id}/execution/resume`

Body: `{"campaign": 12}`. Allowed only from `paused`; moves to `ready` and relaunches the loop. Resume is not an authorization: every operation still passes eligibility and admission. `409` when the campaign is not paused.

### POST `/api/tasks/{id}/execution/cancel`

Body: `{"campaign": 12, "reason": "…"}`. Allowed from every live state. Cancels the in-flight run through the existing per-run cancel path, transitions to `cancelled`, drops in-memory approvals and hints. `409` when already terminal (the message names the state).

### POST `/api/tasks/{id}/execution/approve`

Body:

```json
{
  "campaign": 12,
  "tool": "jwt_tool",
  "operation": "decode",
  "approve": true,
  "input": {"token": "…"},
  "reason": "operator supplied the token for this run"
}
```

| Field | Notes |
| --- | --- |
| `approve` | Required boolean. Absent → `400` |
| `tool`, `operation` | Optional check; when present they must match the pending decision exactly, otherwise `409` |
| `input` | Optional operator input for **this dispatch only**. Held in memory; never persisted, logged or checkpointed |

Success `200`:

```json
{
  "task_id": 7, "approved": true, "campaign": { …campaign view… },
  "note": "The decision was recorded and the campaign resumed. Dispatch still passes through admission; supplied input is held in memory only and never persisted."
}
```

Failures:

| Status | Condition |
| --- | --- |
| `409` | campaign is not `waiting_approval`, the pending decision is unreadable, the approval does not match, or the state changed |
| `404` | campaign not found for this task |

Behaviour:
- `approve=false` appends `approval_rejected`, records a synthetic rejection for that operation and resumes the campaign (`waiting_approval → running`). The campaign re-decides and does not end.
- `approve=true` moves `waiting_approval → ready`; the loop re-runs the full eligibility gate with the supplied input and dispatches only if it still passes. An approval can never waive a limit, the target gate, scope, egress, tool enablement or the operator-only policy.

### GET `/api/tasks/{id}/execution/limits`

```json
{
  "task_id": 7,
  "defaults": { …default ExecutionLimits… },
  "limits": { …limits of the live campaign, or defaults… },
  "campaign_id": 12 | null
}
```

### PUT `/api/tasks/{id}/execution/limits`

Body: `{"campaign": 12, "limits": { …all ten fields… }}`. Validated (`422`), refused on a terminal campaign (`409`). Persists on the campaign and applies from the next cycle:

```json
{
  "task_id": 7, "campaign_id": 12, "limits": { … },
  "note": "Limits were persisted on the campaign and apply from its next cycle."
}
```

---

## 3. Limit ranges

`ValidateExecutionLimits` rejects anything outside these bounds; there is no `0 = unlimited` shortcut.

| Field | Min | Max | Default |
| --- | --- | --- | --- |
| `max_operations` | 1 | 50 | 10 |
| `max_operations_per_version` | 1 | 50 | 5 |
| `max_parallel` | 1 | 4 | 1 |
| `max_depth` | 1 | 100 | 8 |
| `max_duration_minutes` | 1 | 1440 | 60 |
| `operation_timeout_seconds` | 0 | 3600 | 0 (tool default) |
| `max_retries` | 0 | 5 | 1 |
| `max_consecutive_failures` | 1 | 10 | 2 |
| `max_repeated_operations` | 0 | 5 | 0 |
| `max_budget` | 1 | 50 | 10 |

---

## 4. Event kinds

| Kind | Emitted when |
| --- | --- |
| `campaign_started` | Operator/agent started the campaign |
| `mode_selected` | Mode was recorded at start |
| `decision_generated` | Every `Decide` result |
| `operation_selected` | A run candidate was chosen |
| `admission_rejected` | Eligibility or admission refused the candidate (also the source of synthetic rejections) |
| `admission_accepted` | Admission created (or deduplicated) a run |
| `operation_dispatched` | The run was started through the runner |
| `operation_completed` / `operation_failed` | Run finished; failure includes timeout, cancel and non-zero exit (unless a tolerant parser completed it) |
| `retry_scheduled` | Reserved in the event vocabulary; the runtime does not currently emit it. A retry appears as a fresh `decision_generated`/`operation_selected` after `operation_failed` |
| `evidence_updated` | Completed output recorded as an observation (not a finding) |
| `strategy_reassessed` | A new strategy version was adopted |
| `approval_requested` / `approval_granted` / `approval_rejected` | Supervised decisions |
| `campaign_paused` / `campaign_resumed` / `campaign_cancelled` / `campaign_completed` / `campaign_failed` | Lifecycle |
| `budget_exhausted` | A campaign limit stopped execution |
| `campaign_recovered` | Startup recovery parked an interrupted campaign |
| `checkpoint_saved` | A per-cycle checkpoint was written |

---

## 5. Agent API (`advanced_tool`)

Wired through the optional `AdvancedExecutionEngine` interface in `agent/advanced_tool.go`. All actions need a task-bound agent; without the interface they return a clear "not wired in this agent context" error.

### `action=execution_status`

Read-only. Returns the same payload as `GET /api/tasks/{id}/execution`.

### `action=execution_start`

Starts a **supervised** campaign only. Mode is hard-coded; an agent cannot start an autonomous campaign. Optional `limits` (JSON object) is validated and defaults apply. Returns:

```json
{
  "campaign": { …campaign view… },
  "note": "Supervised campaigns dispatch only after an operator approves each operation from the dashboard. Autonomous mode cannot be started by an agent."
}
```

### `action=execution_control`

Fields: `control` (`pause`, `resume`, `cancel`) and optional `reason`. Operates on the task's live campaign. Returns `{"action": "...", "campaign": {…}}`. A missing campaign is an error, not a silent no-op.

`resume` is refused for an autonomous campaign: once an operator has authorized autonomy, only the operator may restart it. The agent may still pause or cancel an autonomous campaign, and may resume a supervised one.

---

## 6. Compatibility

- No existing route was changed or removed.
- `tool_runs.source` accepts `'campaign'` in addition to the existing values; every existing reader tolerates it.
- All routes are task-scoped; there is no global campaign route that would expose another task's campaign.
