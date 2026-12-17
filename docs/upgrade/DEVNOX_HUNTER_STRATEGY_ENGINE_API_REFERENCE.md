# DEVNOX HUNTER — Autonomous Security Reasoning & Strategy Engine

## API Reference

Date: 2026-11-21
Base path: `/api`
All strategy routes are registered on the existing authenticated API mux (`s.cors(s.requireAuth(mux))`). They require the same session cookie or API token as every other `/api` route.

The engine has **no execution endpoint**. These routes read, compute and persist strategy records; dispatching a tool remains `POST /api/tasks/{id}/advanced-tools/{tool}/run` (and the agent `advanced_tool` action `run`), which goes through the existing admission and target gate.

---

## 1. Endpoint summary

| Method | Path | Writes | Executes | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/api/tasks/{id}/strategy` | no | no | Current strategy version + live intelligence, reasoning, graph, plan, decision |
| GET | `/api/tasks/{id}/strategy/intelligence` | no | no | Intelligence profile and relationship graph only |
| POST | `/api/tasks/{id}/strategy/refresh` | maybe | no | Reassess; append a version only if evidence changed |
| POST | `/api/tasks/{id}/strategy/generate` | yes | no | Force a new version |
| GET | `/api/tasks/{id}/strategy/history` | no | no | Append-only version list (newest first) |
| GET | `/api/tasks/{id}/strategy/decisions` | no | no | Decision log (newest first) |
| POST | `/api/tasks/{id}/strategy/control` | yes (status) | no | Pause / resume / cancel / complete |
| POST | `/api/tasks/{id}/strategy/approve` | yes (decision) | no | Approve or reject an operator-only action |

`{id}` is the task id as used by the rest of the task API. A task that does not exist returns `404 {"error":"task not found"}`.

Errors use the platform's standard shape: `{"error": "<message>"}`.

---

## 2. Payload: current strategy

`GET /api/tasks/{id}/strategy` and the response of generate/refresh return:

```json
{
  "task_id": 42,
  "intelligence": { ... },
  "reasoning": { ... },
  "graph": { ... },
  "plan": { ... },
  "validation": { "ok": true, "warnings": [] },
  "strategy": { ... } | null,
  "version": 3,
  "status": "active",
  "generated_at": "2026-11-21T10:00:00Z",
  "decision": { ... } | null,
  "preview": { ... },              // only when no version exists
  "enrichment_rejected": ["..."]   // generate/refresh only, when an LLM reply was refused
}
```

- When no version exists, `strategy` is `null`, `version` is `0`, `status` is `""`, `preview` carries the computed strategy without narrative, and `decision` is `null`.
- `decision` is computed at request time from the latest version and the task's run history; it is not stored.

### 2.1 `intelligence`

```json
{
  "task_id": 42,
  "target": "https://app.example/",
  "generated_at": "2026-11-21T10:00:00Z",
  "kinds":        [Property],
  "hosts":        [Property],
  "endpoints":    [Property],
  "technologies": [Property],
  "services":     [Property],
  "auth":         [Property],
  "findings":     [FindingFact],
  "unknown":      [Unknown],
  "assets": 12,
  "runs": 7,
  "digest": "9f2c1a7d3b5e4c60"
}
```

`Property`:

```json
{
  "kind": "technology",
  "value": "nginx",
  "sources": ["asset:12", "agent"],
  "confidence": 0.93,
  "first_seen": "2026-11-20T09:12:00Z",
  "last_seen": "2026-11-21T08:44:00Z",
  "verification": "confirmed",   // confirmed | inferred | contradicted | unknown
  "notes": ["optional"]
}
```

`FindingFact`:

```json
{
  "id": 88,
  "name": "JWT none algorithm accepted",
  "vuln_class": "jwt",
  "severity": "high",
  "status": "pending",
  "verification": "unverified",
  "poe": 0,
  "has_evidence": true,
  "retest": "inconclusive",      // reproduced | fixed | inconclusive | omitted
  "asset_ids": [12],
  "created_at": "2026-11-20T10:00:00Z",
  "confidence": 0.4,
  "confirmed": false,
  "contradicted": false
}
```

`Unknown`:

```json
{
  "area": "TLS configuration",
  "why": "No HTTPS endpoint or TLS assessment result has been recorded.",
  "suggested_action": "Run a TLS configuration check once an HTTPS endpoint is confirmed."
}
```

### 2.2 `graph`

```json
{
  "nodes": [
    { "id": "asset:12", "kind": "app", "label": "app.example", "confirmed": true }
  ],
  "edges": [
    { "from": "asset:12", "to": "tech:nginx", "relation": "app_technology",
      "confirmed": true, "source": "asset:12" }
  ]
}
```

Relations: `domain_subdomain`, `domain_app`, `app_api`, `app_endpoint`, `app_technology`, `host_service`, `service_version`, `app_auth`, `asset_finding`, `finding_evidence`, `test_result`.

### 2.3 `reasoning`

```json
{
  "system_summary": "Observed target type: endpoint; Technologies: nginx, jwt; 3 endpoint(s) recorded; Authentication: not observed.",
  "narrative": "optional LLM text",
  "exposed": ["https://app.example/"],
  "priorities": [Priority],
  "untested": [Unknown],
  "techniques": ["content and route discovery", "token and JWT analysis"],
  "missing_evidence": ["finding 88 (JWT none algorithm accepted): no verification verdict"],
  "next": { "tool_id": "jwt_tool", "operation": "decode", "phase": "token",
            "priority": 61, "reason": "..." },
  "skips": [ { "tool_id": "hydra", "operation": "attack", "status": "operator_only",
               "reason": "..." } ],
  "change_triggers": ["A verification verdict for finding 88 changes its confidence and priority."],
  "deterministic": true
}
```

`Priority`:

```json
{
  "key": "finding:88",
  "kind": "finding",              // finding | area
  "label": "JWT none algorithm accepted",
  "score": 62,
  "tier": "critical",             // critical | high | medium | low
  "factors": [ { "name": "severity", "effect": 42, "why": "High severity" } ],
  "explanation": "High severity; Stored evidence backs the observation; ... This is theoretical risk: no verified exploitability evidence yet.",
  "confirmed": false
}
```

### 2.4 `plan`

Milestone A `ChainPlan`:

```json
{
  "profile": { "target": "...", "kinds": ["web_app"], "technologies": ["jwt"],
               "services": [], "endpoints": ["https://app.example/"] },
  "selected": [
    { "tool_id": "jwt_tool", "tool_name": "JWT Tool", "operation": "decode",
      "title": "Decode observed JWT", "kind": "assess", "phase": "token",
      "score": 61, "status": "selected", "order": 1,
      "reasons": ["high-impact token surface"], "prior_runs": 0 }
  ],
  "skipped": [
    { "tool_id": "hydra", "tool_name": "Hydra", "operation": "attack",
      "score": 0, "status": "operator_only",
      "skip_reason": "requires explicit operator authorization",
      "requires_authorization": true }
  ],
  "depth": 0, "max_depth": 8, "budget": 5, "executed": 0,
  "generated_at": "2026-11-21T10:00:00Z"
}
```

`status` values: `selected`, `skipped`, `blocked`, `operator_only`, `not_relevant`. Privileged operations carry `requires_privilege: true`.

### 2.5 `validation`

```json
{ "ok": false, "errors": ["planned operation hydra/attack is operator-only and cannot be autonomously dispatched"],
  "warnings": ["objective obj-token has no rationale"] }
```

An invalid strategy is never persisted; the write endpoints return `422` and the refusal is recorded as a `refused` decision.

### 2.6 `strategy`

```json
{
  "id": "42-v3",
  "version": 3,
  "task_id": 42,
  "status": "active",
  "target": "https://app.example/",
  "summary": "Observed target type: endpoint; ... 4 objective(s), 2 planned operation(s), 3 unanswered question(s).",
  "objectives": [
    {
      "id": "obj-token",
      "title": "Assess token and JWT handling",
      "kind": "assess",
      "area": "Token handling",
      "rationale": "Selected because the observed profile points at this area: token.",
      "priority": 36,
      "tool_ops": ["jwt_tool/decode"],
      "expected_evidence": ["token structure and algorithm observations"],
      "success_criteria": ["observed tokens have been decoded and their properties recorded"],
      "stop_conditions": ["the objective's evidence is recorded", "the operation fails and its retry limit is reached",
                           "the strategy budget or depth limit is reached",
                           "the operator pauses, cancels or rejects the strategy"],
      "status": "planned",
      "source": "deterministic"
    }
  ],
  "reasoning": { ... },
  "plan": { ... },
  "constraints": { "budget": 5, "max_depth": 8, "max_retries": 1, "time_limit_minutes": 60 },
  "authorization_requirements": [
    "hydra/attack is operator-only and is never dispatched by the agent; it requires explicit operator authorization from the dashboard."
  ],
  "unresolved": ["TLS configuration: No HTTPS endpoint or TLS assessment result has been recorded."],
  "created_at": "2026-11-21T10:00:00Z",
  "status_changed_at": "2026-11-21T10:05:00Z",
  "supersedes": 2,
  "version_reason": "added operation jwt_tool/decode.",
  "intel_digest": "9f2c1a7d3b5e4c60",
  "enriched": false
}
```

Objective `kind`: `investigate` | `assess` | `verify`. `status`: `planned` | `in_progress` | `completed` | `blocked`. `source`: `deterministic` | `llm`.

### 2.7 `decision`

```json
{
  "action": "run",                  // run | await_approval | paused | stop
  "tool_id": "jwt_tool",
  "operation": "decode",
  "reason": "high-impact token surface (retry 1 of 1 after failure)",
  "stop_reason": "omitted unless action=stop",
  "budget": 5,
  "budget_left": 4,
  "executions": 1,
  "depth_left": 7,
  "approvals": [
    { "tool_id": "hydra", "operation": "attack", "reason": "requires explicit operator authorization" }
  ]
}
```

`action=run` is a recommendation. The caller must still dispatch through admission. `await_approval` lists operator-only operations and never dispatches.

---

## 3. Endpoints

### 3.1 `GET /api/tasks/{id}/strategy/intelligence`

Response `200`:

```json
{ "task_id": 42, "intelligence": { ... }, "graph": { ... } }
```

Errors: `404` unknown task, `500` storage failure. No writes, no runs.

### 3.2 `POST /api/tasks/{id}/strategy/refresh`

Recomputes from recorded rows plus optional signals and appends a version **only if the intelligence digest changed** (or the strategy is being restarted after a forced generate). Never calls the LLM.

Request body (all optional; body limit 1 MiB):

```json
{
  "signals": [
    { "kind": "technology", "value": "nginx", "source": "agent", "verification": "inferred" }
  ],
  "budget": 6,
  "max_depth": 10,
  "max_retries": 1,
  "time_limit_minutes": 90,
  "enrich": true,
  "reason": "operator note"
}
```

- `signals.kind`: `kind|host|endpoint|technology|service|auth`.
- `signals.verification`: `inferred` (default), `confirmed`, `contradicted`. A signal can add or weaken but never removes a stored value.
- `enrich`: defaults to `true`; set `false` to skip the optional LLM call entirely.
- `budget` 1–50, `max_depth` 1–100, `max_retries` 0–5, `time_limit_minutes` 1–1440. Omitted/invalid values fall back to plan/default values and are validated before persistence.

Response `200`: the current-strategy payload, plus `enrichment_rejected` when applicable.

Errors: `404` task; `422` strategy failed validation (nothing persisted; a `refused` decision is recorded); `500` storage failure.

### 3.3 `POST /api/tasks/{id}/strategy/generate`

Same request and response as refresh, but **forces** a new version even when the digest is unchanged. The new version is labelled accordingly; if the previous version was `cancelled` or `completed`, the restarted version becomes `active`.

### 3.4 `GET /api/tasks/{id}/strategy/history?limit=20`

`limit` is clamped: ≤0 or >100 → 20.

Response `200`:

```json
{
  "task_id": 42,
  "versions": [
    { "version": 3, "status": "active", "summary": "...", "reason": "added operation jwt_tool/decode.",
      "intel_digest": "9f2c1a7d3b5e4c60", "created_by": "operator",
      "created_at": "2026-11-21T10:00:00Z" }
  ],
  "count": 3
}
```

Newest first. The full strategy document is not included here; fetch a version's content through the current-strategy endpoint while it is latest.

### 3.5 `GET /api/tasks/{id}/strategy/decisions?limit=50`

`limit` is clamped: ≤0 or >200 → 50.

Response `200`:

```json
{
  "task_id": 42,
  "decisions": [
    { "id": 17, "task_id": 42, "version": 3, "kind": "reassessed",
      "detail": { "summary": "...", "objectives": 4, "selected": 2, "warnings": [] },
      "reason": "added operation jwt_tool/decode.", "created_by": "operator",
      "created_at": "2026-11-21T10:00:00Z" }
  ],
  "count": 1
}
```

`kind` values observed in the implementation: `generated`, `reassessed`, `paused`, `active`, `cancelled`, `completed`, `approved`, `rejected`, `refused`, `enrichment_rejected`.

### 3.6 `POST /api/tasks/{id}/strategy/control`

Request (body limit 64 KiB):

```json
{ "action": "pause", "reason": "investigating scope change" }
```

`action`: `pause` | `resume` | `cancel` | `complete`.

Allowed transitions:

| From | pause | resume | cancel | complete |
| --- | --- | --- | --- | --- |
| active | yes | no | yes | yes |
| paused | no | yes | yes | yes |
| cancelled | no | no | no | no |
| completed | no | no | no | no |

Response `200`:

```json
{ "task_id": 42, "version": 3, "status": "paused",
  "note": "Strategy state changed. In-flight runs are not killed; use task pause or per-run cancel for that." }
```

Errors: `400` invalid body or transition; `404` no strategy exists for the task; `500` storage failure.

Pausing the strategy stops autonomous selection. It does **not** kill a tool run already in flight; use task pause or per-run cancel for that.

### 3.7 `POST /api/tasks/{id}/strategy/approve`

Records an operator decision for an operation that requires operator authorization (or is not agent-allowed). It never dispatches.

Request (body limit 64 KiB):

```json
{ "tool": "hydra", "operation": "attack", "approve": true, "reason": "authorized for this window" }
```

Response `200`:

```json
{ "task_id": 42, "tool": "hydra", "operation": "attack", "approved": true,
  "note": "Decision recorded. Approval never dispatches the operation; an operator must run it from the dashboard, where authorization and the target gate are re-checked." }
```

Errors:

- `400` unknown tool, unknown operation, or an operation that does not require approval (registered, `AgentAllowed`, not `RequiresAuthorization`);
- `404` unknown task;
- `500` storage failure.

---

## 4. Agent tool actions

`advanced_tool` (available to planner and worker) exposes four actions through the existing tool schema:

| Action | Calls | Result |
| --- | --- | --- |
| `strategy` | `AdvancedStrategy` | Full current-strategy payload (same data as `GET .../strategy`) |
| `strategy_refresh` | `AdvancedStrategyRefresh` | Deterministic reassessment; appends a version only when evidence changed; actor `agent`; no LLM |
| `strategy_next` | `AdvancedStrategyNext` | `{task_id, version, status, decision}`; if no version exists, a `stop` decision telling the agent to refresh first |
| `strategy_decisions` | `AdvancedStrategyDecisions` | `{task_id, decisions, count}` |

All four require a task context (`t.taskID > 0`); otherwise the tool returns "advanced tool requires a task context". If the runner does not implement `AdvancedStrategyEngine`, the tool returns a clear "did not wire the strategy engine" error instead of panicking.

The tool's stored schema and description are upgraded at startup for already-seeded databases without changing bindings, enabled flags or other properties.

None of these actions executes a tool. Dispatch remains `action=run`, which passes `admitAdvancedRun`.

---

## 5. Frontend client methods

`web/src/lib/api.ts`:

```ts
api.strategy(taskId)
api.strategyIntelligence(taskId)
api.generateStrategy(taskId, input)
api.refreshStrategy(taskId, input)
api.strategyHistory(taskId, limit = 20)
api.strategyDecisions(taskId, limit = 50)
api.controlStrategy(taskId, { action, reason? })
api.approveStrategyAction(taskId, { tool, operation, approve, reason? })
```

`StrategyGenerateInput`:

```ts
{ budget?: number; max_depth?: number; max_retries?: number;
  time_limit_minutes?: number; enrich?: boolean; reason?: string }
```

Client-side the generate/refresh form sends only positive numeric values; empty inputs are omitted so the server defaults apply.

---

## 6. Persistence contract

Tables `strategy_versions` and `strategy_decisions` (migration `0014_strategy_engine.sql`):

- versions are append-only; `UNIQUE (task_id, version)` makes a rewrite impossible;
- `status` on the version row is authoritative for lifecycle state;
- both tables cascade on task deletion;
- decision rows carry `version` (0 when a decision concerns no version, e.g. approving before a strategy exists) and an optional JSON `detail`;
- no strategy endpoint updates or deletes an existing strategy document, finding, asset, run or evidence row.
