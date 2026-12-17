# Milestone D.1 — API Reference

All endpoints are served by the existing authenticated router. Every request
requires the same authentication as the rest of `/api` (session cookie or
bearer token); a missing/expired session yields 401. Errors are
`{"error": "<message>"}` with a 4xx/5xx status. Task-scoped endpoints return
404 when the task is unknown and 503 when PostgreSQL is unavailable.

These routes are additive to Milestone D; no existing route changed its
contract.

---

## 1. Typed attack graph

### `GET /api/tasks/{id}/graph`
Returns the stored typed graph (from the last refresh/ingest), not a live
derivation.

Query: `kind` (entity kind), `state` (entity state), `type` (relationship type),
`limit` (default 500), `offset` (default 0).

Response:
```json
{
  "task_id": 42,
  "entities": [{ "stable_id": "...", "kind": "endpoint", "state": "validated",
                 "source": "assets", "confidence": 0.9,
                 "first_seen": "...", "last_seen": "...",
                 "evidence": ["..."], "explanation": "..." }],
  "relationships": [{ "stable_id": "...", "from": "...", "to": "...",
                      "type": "has_finding", "source": "findings",
                      "confidence": 1, "evidence": ["..."] }],
  "total": 123, "limit": 500, "offset": 0,
  "by_state": {"validated": 10, "hypothesized": 4},
  "by_kind": {"endpoint": 30},
  "note": "the stored graph is a snapshot of recorded facts plus explicitly ingested evidence; a node is never proof of a path"
}
```

### `GET /api/tasks/{id}/graph/{stableID...}`
One entity with its incident edges and append-only history. `stableID` may
contain slashes (the route captures the rest of the path).

### `GET /api/tasks/{id}/graph/events?stable_id=&limit=100`
Append-only graph history, newest first. Optional `stable_id` narrows to one
entity.

### `POST /api/tasks/{id}/graph/ingest`
Stores explicitly supplied identity/control-plane entities and relationships
(e.g. IAM roles, trusts, permissions). Body:
```json
{ "source": "operator:iam-export",
  "entities": [ { "stable_id": "...", "kind": "iam_role", "label": "...",
                  "state": "validated", "confidence": 0.8,
                  "evidence": ["policy document"] } ],
  "relationships": [ { "from": "...", "to": "...", "type": "can_assume",
                       "confidence": 0.8 } ] }
```
`source` defaults to `operator:ingest` and is applied to rows that omit their
own. Validation failure is 422. The 200 response echoes the stored rows with
the note that ingestion never validates an attack path and never overwrites a
derived fact.

### `GET /api/tasks/{id}/graph/export?format=json|graphml|dot`
Derives the graph from current facts and returns it as a download
(`Content-Disposition: attachment`). JSON includes `graph`, `assessments`,
`summary` and the note that reachability alone is never a compromise.
GraphML/DOT include entity/edge attributes and path annotations.

---

## 2. Attack paths (D.1 additions)

### `GET /api/tasks/{id}/attack-paths`
Live derivation joined with stored first-seen identity. Response includes
`paths` (live), `stored` (map by signature), `summary`, `notes`.

### `POST /api/tasks/{id}/attack-paths/refresh`
The only write path for stored paths. Response:
```json
{ "task_id": 42, "paths": [ ... ], "stored": { "<signature>": { "state": "hypothesized", ... } },
  "created": 1, "updated": 0, "events": 2,
  "rejected": [ { "path_id": 7, "signature": "...", "previous_state": "validated" } ],
  "truncated": false }
```
`rejected` lists stored routes absent from this derivation that were moved to
`rejected` (history retained). Empty when the derivation is truncated.

### `GET /api/tasks/{id}/attack-paths/events?limit=100`
Append-only path history, including `state_change` events for rejections and
reactivations.

---

## 3. Verification adapters

### `GET /api/verification/adapters?class=&allow_intrusive=false`
Without `class`: `{ "adapters": [...], "count": 10 }`.
With `class`: `{ "class": "xss", "selected": {...}|null, "found": true,
"adapters": [...] }`. Selection prefers the least intrusive sufficient adapter;
intrusive adapters are only selected when `allow_intrusive=true`.

Adapter fields: `id`, `name`, `class`, `method` (`passive`, `non_invasive`,
`intrusive`, `isolated_proof`), `risk`, `intrusive`, `requires_authorization`,
`requires_fixture`, `prerequisites`, `input_schema`, `evidence_schema`,
`proves`, `never_proves`, `version`.

### `POST /api/verification/selftest`
Runs the loopback fixture runner (positive + negative control) and returns the
two outcomes with evidence. Sends traffic only to a loopback fixture.

---

## 4. Remediation and retests

Remediation lifecycle (existing): `POST/GET
/api/tasks/{id}/findings/{finding_id}/remediation` with
`{"action": "recommend"|"approve"|"start"|"apply"|"schedule_verification"|...}`.

### `POST /api/tasks/{id}/findings/{finding_id}/retests`
Body:
```json
{ "schedule_kind": "immediate|delayed|scheduled|recurring|manual",
  "delay_seconds": 0, "run_at": "RFC3339", "interval_seconds": 0,
  "max_attempts": 3, "expires_at": "RFC3339", "dedupe_key": "fix-1",
  "plan": { "adapter": "http_reflection", "probe": "reflection",
            "vuln_class": "xss", "baseline": {"method":"GET","url":"https://...",
                                               "headers":{"Authorization":"..."}},
            "parameter": "q", "parameter_in": "query", "marker": "...",
            "max_requests": 4, "timeout_ms": 5000 } }
```
201 with `{ "retest": {...}, "created": true, "note": "..." }`; 200 with
`created:false` when an active job with the same `dedupe_key` exists (same job
returned). The view sets `plan_redacted: true`; the plan (including
credential headers) is never returned. Validation errors are 422: unknown
schedule kind, `interval_seconds < 60` for recurring, plan that fails
`remediation.Plan.Validate`, `expires_at` in the past, or a record not in
`applied`/`verification_pending`.

### `GET /api/tasks/{id}/retests?limit=200`
Jobs newest first with state counts.

### `GET /api/tasks/{id}/retests/{retest_id}`
One job (redacted plan).

### `POST /api/tasks/{id}/retests/{retest_id}/cancel`
### `POST /api/tasks/{id}/retests/{retest_id}/reschedule`
Body: `{ "delay_seconds": n }` or `{ "run_at": "RFC3339" }` (validated).
### `POST /api/tasks/{id}/retests/{retest_id}/run`
Queues the job for the worker's next tick (any schedule kind; 409 if already
running). The worker still revalidates every control before sending traffic.

### Remediation timeline
`GET /api/tasks/{id}/remediation/timeline?limit=50` — before/after comparisons
with `outcome` (`fully_fixed`, `partially_reduced`, `not_fixed`, `regression`,
`unverifiable`), before/after verification IDs, comparison JSON and reason.

---

## 5. Detection validation

### `GET /api/detection/connectors`
Inventory with `has_credentials`, health timestamps; never includes credential
values.

### `PUT /api/detection/connectors/{name}`
Create or update a connector:
```json
{ "kind": "siem", "enabled": true,
  "capabilities": ["web_alerts"],
  "config": { "product": "splunk",
              "base_url": "https://splunk.example:8089", "index": "main",
              "search_name": "", "page_size": 200, "timeout_seconds": 30,
              "max_retries": 2, "min_interval_ms": 1000,
              "allow_insecure_http": false } }
```
`product` selects the adapter (`splunk`, `elastic`, `sentinel`, `defender`).
Capabilities are filtered to those the kind can supply; unknown kinds are 422.

### `PUT /api/detection/connectors/{name}/credentials`
Write-only. Body is any subset of
`{ "token": "...", "username": "...", "password": "...", "api_key": "..." }`;
an empty string clears that field. Response lists `fields_updated` and
`has_credentials`; values are never echoed. 503 when the secret store is not
initialised.

### `POST /api/detection/connectors/{name}/health`
Probes the product read-only (Splunk `GET /services/server/info`; Elastic
`GET /`; Sentinel/Defender token endpoints). A disabled connector returns
`ok:false` with "unavailable, never healthy". Response:
`{ "health": { "ok": bool, "detail": "...", "checked_at": "..." }, "connector_name": "...", "note": "..." }`.

### `POST /api/tasks/{id}/detections/evaluate`
Correlates caller-supplied telemetry with recorded activity:
```json
{ "scenario_id": "benign-scan-probe",
  "connector_name": "splunk-prod",
  "activity": { "ref": "nuclei/scan", "run_id": 0, "executed": true,
                "started_at": "...", "ended_at": "...", "marker": "artex-test" },
  "events": [ { "time": "...", "sourcetype": "web_alert", "host": "web-01",
                "alert": true, "kind": "web_alert", "marker": "artex-test" } ] }
```
At most 8 MiB / a fixed event cap of telemetry per call (422 beyond).
`connector_name`/`connector_id` attribute the run; the correlation itself uses
only the supplied events. Result status is one of `detected`,
`partially_detected`, `not_detected`, `telemetry_missing`,
`integration_unavailable`, `blocked`, `failed`, `inconclusive`.

### `POST /api/tasks/{id}/detections/query`
Runs one bounded read-only connector query and stores both the run and the
query audit:
```json
{ "scenario_id": "benign-scan-probe", "connector_name": "splunk-prod",
  "activity": { "ref": "...", "executed": true, "marker": "artex-test" },
  "window_start": "RFC3339", "window_end": "RFC3339", "limit": 500 }
```
Window defaults to the activity window; capped at 24 hours. 201 with
`{ "run": {...}, "result": {...}, "query": {...}, "note": "..." }`.

### `GET /api/tasks/{id}/detections?limit=200`
Runs plus ATT&CK `coverage` (per-technique states and a detection rate whose
basis excludes unavailable/untested runs).

### `GET /api/tasks/{id}/detections/coverage`
Aggregate only.

### `GET /api/tasks/{id}/detections/queries?limit=100`
Audit of every read-only query, including blocked and failed ones
(`state`, `pages`, `requests`, `events`, `truncated`, `duration_ms`, `error`).

---

## 6. Strategy context (D.1 behaviour)

Existing routes (`GET /api/tasks/{id}/strategy`, `/strategy/history`,
`/strategy/decisions`, `POST /strategy/generate|refresh`) now include:

* `strategy.recommendations[]` — `{ id, kind (discovery|verification|retest|detection), area, title, why, evidence[], prerequisites[], expected_result, risk, authorization, alternatives[], bounded budget }`. IDs: `rec-path-<path-signature>`, `rec-detection-connector`, `rec-detection-baseline`.
* `strategy.context_digest` — changes only when the D.1 evidence changes.
* `strategy.version_reason` — names the evidence class ("Milestone D.1") for a
  context-only version.
* Recommendations never contain a tool operation; the plan remains the single
  planner's output, and dispatch still requires the gate/approval/egress path.
