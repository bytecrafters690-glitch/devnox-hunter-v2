# DEVNOX HUNTER — API Reference (upgrade surfaces)

Date: 2026-11-22. This reference covers the endpoints introduced or changed by
the upgrade programme. The pre-existing ARTEX/DEVNOX HUNTER API remains
unchanged; only the surfaces relevant to the advanced toolchain, strategy,
autonomous execution, verification, remediation, detection, attack graph and
runtime configuration are documented here.

Authentication: every endpoint below requires the normal session/bearer
authentication unless explicitly noted. No endpoint exposes secrets. Request
bodies are size-limited (32 KiB for tool config, `advancedRequestLimit` for
runs) and decoded strictly.

Status codes follow the server's standard handling: 400 invalid input, 401/403
authentication/authorization refusal, 404 unknown object, 409 state conflict,
500 internal failure. A refused advanced run returns 403 with the policy
reason; an invalid operation input returns 400 and creates no run row.

---

## 1. Runtime configuration

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/config/effective` | Effective runtime configuration + provenance, issues, mandatory controls |

Response shape:

```json
{
  "effective": {
    "autonomous_planning": true, "autonomous_execution": true,
    "adaptive_chaining": true, "tool_execution": true,
    "intrusive_verification": true, "isolated_proof": true,
    "remediation_retest": true, "detection_validation": true,
    "tool_overrides": {}, "campaign_budget": 5, "execution_depth": 8,
    "tool_timeout_seconds": 0, "tool_concurrency": 0, "tool_retries": 0,
    "tool_rate_limit_ms": 0, "verification_level": "intrusive"
  },
  "sources": { "tool_execution": "default", "tool:hydra": "env DEVNOX_HYDRA_ENABLED" },
  "issues": [],
  "mandatory_controls": ["target ownership/scope approval (Target Gate) is always enforced", "..."]
}
```

Never contains secrets. Details: `DEVNOX_CONFIGURATION_REFERENCE.md`.

## 2. Advanced tools — catalog and configuration

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/advanced-tools` | All 14 tools with config, capabilities, capability summary and run statistics |
| GET | `/api/advanced-tools/{tool}` | One tool (same shape) |
| GET | `/api/advanced-tools/capabilities` | Central capability report for all tools (per-operation state + run evidence) |
| GET | `/api/advanced-tools/{tool}/health` | Resolved binary/asset health and enabled flag |
| PUT | `/api/advanced-tools/{tool}` | Set `enabled` and allow-listed `config` keys |
| GET | `/api/advanced-tools/starkiller/launch` | Mint a one-time ticket and open the served Starkiller GUI session |

Tool view (abridged):

```json
{
  "id": "empire", "name": "PowerShell Empire", "category": "Advanced Exploitation & Adversary Emulation",
  "enabled": true,
  "config": { "binary_path": "", "api_url": "https://empire.example:1337" },
  "operations": [ { "id": "health", "kind": "status", "timeout_seconds": 30, "requires_authorization": false } ],
  "capabilities": [
    {
      "tool_id": "empire", "operation": "health", "adapter": "native", "implemented": true,
      "test_level": "unit", "state": "ready", "detail": "",
      "runs": { "total": 3, "completed": 2, "failed": 1, "last_status": "completed", "executed": true, "verified": true }
    }
  ],
  "capability_summary": { "total": 6, "implemented": 5, "unsupported": 1, "ready": 4,
    "requires_configuration": 1, "requires_authorization": 0, "requires_privilege": 0, "disabled": 0 }
}
```

Capability semantics:

- `state`: `ready` | `requires_configuration` | `requires_authorization` |
  `requires_privilege` | `disabled` | `unsupported` | `blocked_by_policy`.
- `adapter`: `exec` | `native` | `probe` | `delegated` (empty + `unsupported`
  for declared-but-unimplemented operations).
- `test_level`: `unit` when this repository unit-tests the planner/parser.
- `runs.executed`: a run reached a terminal state.
- `runs.verified`: at least one completed run produced parsed observations —
  never a status probe or a queue entry.

`PUT` body:

```json
{ "enabled": true, "config": { "binary_path": "/opt/custom/hydra" } }
```

Only registry-declared config keys are accepted; unknown keys, values longer
than 2048 bytes, NUL/newline characters and more than 32 keys are rejected.

## 3. Advanced tool runs

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/advanced-tools/{tool}/run` | Start a system-scope run (no task) |
| GET | `/api/advanced-tools/{tool}` runs via `/api/advanced-tool-runs` | Global run history |
| GET | `/api/advanced-tool-runs` | List global runs (`tool_id` filter supported) |
| GET | `/api/advanced-tool-runs/{run}` | One run |
| POST | `/api/advanced-tool-runs/{run}/cancel` | Cancel a running run |
| POST | `/api/tasks/{id}/advanced-tools/{tool}/run` | Start a task-scoped run (target gate applies) |
| GET | `/api/tasks/{id}/advanced-tools/runs` | Task run history |
| GET | `/api/tasks/{id}/advanced-tools/runs/{run}` | One task run |
| POST | `/api/tasks/{id}/advanced-tools/runs/{run}/cancel` | Cancel a task run |
| GET | `/api/tasks/{id}/advanced-tools/plan` | Deterministic chain plan for the task |

Run request body:

```json
{ "operation": "scan", "input": { "target": "https://app.example", "ports": "443" }, "authorize": false }
```

`authorize` must be `true` for operations with `requires_authorization`
(Hydra). Network operations require a task so the target gate and scope apply;
a system-scope network run is refused. Runs are deduplicated: an identical
running/queued run returns `200 { "run": {...}, "deduplicated": true }`
instead of starting a second execution.

Run object (abridged): `id, tool_id, operation, task_id, source
(dashboard|agent|system), status (queued|running|completed|failed|cancelled|
rejected), target, parser, command (masked), summary, observations, stdout,
stderr (redacted, bounded), exit_code, duration_ms, note, error, requested_by,
created_at, started_at, completed_at`.

Agent-side access uses the task-scoped run API through the `advanced_tool`
agent tool; dashboard-only operations (Hydra) are refused for `source=agent`.

## 4. Strategy engine

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/tasks/{id}/strategy` | Current strategy, validation and payload |
| GET | `/api/tasks/{id}/strategy/history` | Strategy versions |
| GET | `/api/tasks/{id}/strategy/decisions` | Decision log |
| GET | `/api/tasks/{id}/strategy/intelligence` | Intelligence snapshot |
| POST | `/api/tasks/{id}/strategy/generate` | Generate a strategy from current intel |
| POST | `/api/tasks/{id}/strategy/refresh` | Reassess/refresh the strategy |
| POST | `/api/tasks/{id}/strategy/approve` | Approve a pending strategy/decision |
| POST | `/api/tasks/{id}/strategy/control` | `{"action": "pause"|"resume"|"cancel"|"complete"}` |

`control` uses `strategy.Transition`, persists the new status and records a
decision. It does not kill in-flight tool runs; use the run cancel endpoints
for that. `complete` requires an active or paused strategy.

## 5. Autonomous execution (campaigns)

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/tasks/{id}/execution` | Campaign status, modes, strategy state, campaign/last campaign, `plan_unavailable` |
| POST | `/api/tasks/{id}/execution/start` | Start a campaign |
| POST | `/api/tasks/{id}/execution/pause` | Pause |
| POST | `/api/tasks/{id}/execution/resume` | Resume |
| POST | `/api/tasks/{id}/execution/cancel` | Cancel |
| POST | `/api/tasks/{id}/execution/approve` | Approve a supervised decision |
| GET | `/api/tasks/{id}/execution/events` | Event stream/log |
| GET | `/api/tasks/{id}/execution/history` | Past campaigns |
| GET | `/api/tasks/{id}/execution/limits` | Campaign limits |
| PUT | `/api/tasks/{id}/execution/limits` | Update campaign limits |

Start body:

```json
{ "mode": "supervised", "authorize": true, "max_operations": 5, "max_depth": 8, "max_minutes": 30 }
```

Start guardrails, evaluated in order and returning the first refusal:
database available; `DEVNOX_AUTONOMOUS_EXECUTION` enabled; valid mode
(`supervised`|`autonomous`); `authorize=true`; valid limits; the task is not
terminal and not paused; an active strategy exists for the task.

Status payload includes `modes` (server-accepted modes),
`strategy_version`, `strategy_status`, `campaign`, `last_campaign` and
`plan_unavailable` (reasons a plan cannot be produced). The dashboard uses
these fields instead of guessing.

## 6. Verification, remediation, detection, attack graph

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/tasks/{id}/findings/{finding_id}/verifications` | Verification history |
| POST | `/api/tasks/{id}/findings/{finding_id}/verify` | Run a verification (strength gated by runtime config) |
| GET | `/api/verification/adapters` | Adapter inventory and capabilities |
| POST | `/api/verification/selftest` | Fixture self-test |
| GET | `/api/tasks/{id}/findings/{finding_id}/remediation` | Remediation state |
| POST | `/api/tasks/{id}/findings/{finding_id}/remediation` | Create/update remediation |
| POST | `/api/tasks/{id}/findings/{finding_id}/remediation/verify` | Verify remediation |
| GET | `/api/tasks/{id}/remediation` | Task remediation overview |
| GET | `/api/tasks/{id}/remediation/timeline` | Timeline |
| GET | `/api/tasks/{id}/retests` | Active/known retests |
| POST | `/api/tasks/{id}/retests/{retest_id}/run` | Run a retest now |
| POST | `/api/tasks/{id}/retests/{retest_id}/reschedule` | Reschedule |
| POST | `/api/tasks/{id}/retests/{retest_id}/cancel` | Cancel |
| POST | `/api/tasks/{id}/findings/{finding_id}/retests` | Schedule a finding retest |
| GET | `/api/exploration/findings/retests/active` | Active retests across findings |
| GET | `/api/exploration/findings/{id}/retests` | Retests for one finding |
| GET | `/api/detection/connectors` | Connectors |
| PUT | `/api/detection/connectors/{name}` | Upsert connector (allow-listed fields) |
| PUT | `/api/detection/connectors/{name}/credentials` | Set sealed connector credentials |
| POST | `/api/detection/connectors/{name}/health` | Probe connector health |
| POST | `/api/tasks/{id}/detections/query` | Query connector |
| POST | `/api/tasks/{id}/detections/evaluate` | Evaluate detections |
| GET | `/api/tasks/{id}/detections` | Detections |
| GET | `/api/tasks/{id}/detections/queries` | Query history |
| GET | `/api/tasks/{id}/detections/coverage` | MITRE coverage |
| GET | `/api/tasks/{id}/attack-graph` | Typed attack graph |
| GET | `/api/tasks/{id}/attack-paths` | Evidence-backed paths |
| POST | `/api/tasks/{id}/attack-paths/refresh` | Rebuild paths |
| GET | `/api/tasks/{id}/attack-paths/events` | Path events |
| GET | `/api/tasks/{id}/graph` | Exploration graph |
| GET | `/api/tasks/{id}/graph/export` | Graph export |
| GET | `/api/tasks/{id}/graph/{stableID...}` | One node/subgraph |
| POST | `/api/tasks/{id}/graph/ingest` | Ingest graph facts (from tools/agent) |
| GET | `/api/tasks/{id}/coverage-graph` | Coverage graph |

Verification strength is refused unless the runtime configuration allows it:
`fixture` always; `isolated` needs `DEVNOX_ISOLATED_PROOF` and a level of at
least `isolated`; `intrusive` needs `DEVNOX_INTRUSIVE_VERIFICATION` and level
`intrusive`. Connector credentials are sealed at rest and never returned.

## 7. Error and status conventions

- Tool run status is terminal: `completed`, `failed`, `cancelled` or
  `rejected`. The runner never panics on tool misbehaviour; problems land in
  `error` with a typed status.
- `rejected` covers policy and validation refusals: disabled tool, missing
  authorization, missing raw sockets, dashboard-only agent dispatch, unknown
  module, missing binary/assets, invalid input.
- `failed` covers execution errors, timeouts (message names the limit) and
  API/transport failures.
- `cancelled` is only reported when the caller context was cancelled, keeping
  operator cancellation distinct from a genuine failure.
- Timeout, cancellation and retry behaviour are bounded by the runtime
  settings (`DEVNOX_TOOL_TIMEOUT_SECONDS`, `TOOL_RETRIES` for idempotent
  scanners only) and by `runGate` (`TOOL_CONCURRENCY`,
  `TOOL_RATE_LIMIT_MS`).

## 8. Compatibility

All upgrade endpoints are additive. Existing routes, request/response shapes
and frontend pages are unchanged except where documented above (the
`/api/config/effective` endpoint is new; capability fields are additive on the
tool payload). No endpoint was removed or renamed; no existing status code was
changed for an existing behaviour.
