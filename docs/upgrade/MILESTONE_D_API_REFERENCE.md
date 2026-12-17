# Milestone D — API Reference

All routes are registered on the existing `http.ServeMux` and served through
`s.requireAuth(mux)` (see `server/server.go:1184`), so they use the same JWT
session, same CORS/Origin rules and same user attribution as every other `/api`
route. No new unauthenticated route was added.

Common error shape (existing `writeErr`):

```json
{ "error": "message" }
```

Typical codes: `400` invalid body, `404` task/finding/record not found,
`409` concurrent state change, `422` invalid action/state/scenario, `503`
database unavailable, `500` internal.

Milestone D never executes a tool from a read endpoint. Write endpoints either
store a deterministic derivation, store an operator statement, or store an
operator-supplied telemetry evaluation.

---

## 1. Target intelligence

### GET `/api/tasks/{id}/intelligence`

Read-only. Builds the live understanding and compares it with the latest stored
snapshot.

Response:

```json
{
  "task_id": 12,
  "understanding": {
    "task_id": 12, "target": "example.test", "generated_at": "...",
    "items": [ { "id": "host:api.example.test", "kind": "host",
                 "value": "api.example.test", "source": "asset",
                 "method": "recorded_asset", "class": "confirmed",
                 "verification": "confirmed", "confidence": 0.9,
                 "first_seen": "...", "last_seen": "...", "evidence": ["..."] } ],
    "unknown": [ { "area": "tls", "why": "...", "suggested_action": "..." } ],
    "counts": { "confirmed": 4, "strong_inference": 1, "weak_inference": 0,
                "contradicted": 0, "unknown": 0 },
    "digest": "hex"
  },
  "stored": { "id": 3, "digest": "hex", "created_at": "...", "same_as_live": true },
  "changes": [],
  "relevant_changes": []
}
```

`stored` is `null` before the first refresh.

### POST `/api/tasks/{id}/intelligence/refresh`

Appends a snapshot only when the digest is new. No request body is required.

Response adds:

```json
{ "created": true, "snapshot_id": 4, "digest": "hex",
  "changes": [ { "item_id": "...", "kind": "...", "value": "...",
                 "change": "added|removed|class_changed|evidence_changed",
                 "previous_class": "weak_inference", "class": "confirmed",
                 "why": "...", "strategy_relevant": true } ],
  "relevant_changes": [], "strategy_warranted": true,
  "note": "an irrelevant observation does not create a new strategy version; ..." }
```

`created=false`, same digest and `strategy_warranted=false` when nothing changed.

---

## 2. Attack paths

### GET `/api/tasks/{id}/attack-paths`

Read-only derivation joined with stored first-seen identity.

```json
{
  "task_id": 12,
  "graph": { "nodes": [...], "edges": [...] },
  "assessments": [ {
    "rank": 1, "signature": "ab12…", "entry": "h:api", "target": "a:3",
    "entry_label": "api.example.test", "target_label": "customer database",
    "state": "partially_validated", "confidence": 0.62, "risk": 7.4,
    "score_breakdown": [ { "name": "verified_strength", "effect": 4.2, "why": "..." } ],
    "findings": [11], "verified_findings": [11], "rejected_findings": [],
    "blocked_findings": [], "steps": [ { "from": "...", "to": "...", "relation": "...", "confirmed": true } ],
    "prerequisites": ["..."], "missing_evidence": ["verified exploitation on the API host"],
    "evidence": ["verification #42 confirmed reflection"],
    "why": "the route reaches a database but one edge is still inferred"
  } ],
  "summary": { "total": 1, "validated": 0, "partially_validated": 1,
               "hypothesized": 0, "rejected": 0, "blocked": 0, "unknown": 0 },
  "stored": { "ab12…": { "id": 5, "state": "partially_validated",
                          "first_seen": "...", "last_seen": "...", "risk": 7.4 } },
  "note": "a path is validated only when every weakness edge on it is verified; ..."
}
```

### POST `/api/tasks/{id}/attack-paths/refresh`

Persists the assessed state of every route and appends a history event on
change. No request body.

```json
{ "task_id": 12, "paths": [ { "id": 5, "signature": "ab12…", "state": "partially_validated",
                              "confidence": 0.62, "risk": 7.4, "...": "..." } ],
  "summary": { "...": 0 }, "events": 2, "assessments": [ "..." ],
  "note": "path states are derived from recorded evidence; insertion never upgrades a path" }
```

### GET `/api/tasks/{id}/attack-paths/events?limit=100`

```json
{ "task_id": 12, "events": [ { "id": 9, "path_id": 5, "signature": "ab12…",
  "kind": "observed|state_change", "previous_state": "hypothesized",
  "state": "partially_validated", "reason": "...", "created_at": "..." } ] }
```

---

## 3. Verification adapters

### GET `/api/verification/adapters`

Optional query: `class` (vulnerability class) and `allow_intrusive=true|false`.

Without filters:

```json
{ "adapters": [ { "id": "http_reflection", "name": "Reflection check",
  "description": "...", "method": "non_invasive", "risk": "low",
  "class": "cross_site_scripting", "probe": "reflection",
  "intrusive": false, "requires_authorization": true,
  "requires_fixture": false, "allowed_for_agent": true,
  "prerequisites": ["..."], "target_requirements": ["..."],
  "timeout_seconds": 60, "input_schema": ["..."], "evidence_schema": ["..."],
  "cleanup": "nothing is written", "confidence": 0.9 } ],
  "count": 10 }
```

With `class`:

```json
{ "class": "sql injection", "selected": { "...": "..." }, "found": true,
  "adapters": [ "..." ] }
```

The endpoint only describes adapters; it does not run one.

---

## 4. Remediation lifecycle

States: `open | recommended | approved | in_progress | applied |
verification_pending | resolved | partially_resolved | reopened | risk_accepted |
unable_to_verify`.

Actions: `recommend | approve | start | apply | schedule_verification |
risk_accept | reopen`. `resolve` does not exist as an action.

### GET `/api/tasks/{id}/remediation`

```json
{ "task_id": 12,
  "items": [ { "finding_id": 11, "name": "...", "vuln_class": "...",
               "severity": "high", "state": "recommended",
               "record": { "id": 3, "state": "recommended", "recommendation": {"...": "..."},
                           "applied_at": null, "resolved_at": null, "created_at": "...", "updated_at": "..." },
               "recommendation": { "kind": "...", "root_cause": "...", "title": "...",
                                   "severity": "high", "technical_reasoning": "...",
                                   "impact": "...", "guidance": ["..."],
                                   "verification_procedure": ["..."], "rollback": ["..."],
                                   "related_paths": ["ab12…"], "evidence": ["..."] } } ],
  "counts": { "recommended": 1 }, "count": 1,
  "note": "an 'applied' mark is an operator statement, never evidence; ..." }
```

### GET `/api/tasks/{id}/findings/{finding_id}/remediation`

```json
{ "task_id": 12, "finding_id": 11, "record": { "...": "..." },
  "verifications": [ { "id": 1, "before_verification_id": 40, "after_verification_id": 42,
                       "outcome": "fully_fixed", "comparison": {"...": "..."},
                       "reason": "...", "created_by": "admin", "created_at": "..." } ],
  "events": [ { "id": 7, "action": "apply", "from_state": "approved",
                "to_state": "applied", "reason": "...", "created_by": "admin" } ] }
```

### POST `/api/tasks/{id}/findings/{finding_id}/remediation`

Body: `{ "action": "apply", "owner": "web-team", "reason": "patched in 2.4.1" }`.

Response:

```json
{ "record": { "...": "..." }, "changed": true, "state": "applied",
  "requires_verification": true,
  "note": "the fix is marked applied; this is an operator statement and does not resolve the finding" }
```

Illegal action/state → `422`. A concurrent change → `409`.

### POST `/api/tasks/{id}/findings/{finding_id}/remediation/verify`

Body (optional): `{ "reason": "post-fix retest" }`.

Requires the record to be `verification_pending` and at least two recorded
verification runs. It does **not** send traffic; it compares the newest two runs.

```json
{ "record": { "state": "resolved", "...": "..." },
  "verification": { "id": 2, "before_verification_id": 40,
                    "after_verification_id": 42, "outcome": "fully_fixed" },
  "comparison": { "outcome": "fully_fixed", "differences": ["..."],
                  "reason": "the weakness was present before ... and ... no longer reproduces it",
                  "before": {"...": "..."}, "after": {"...": "..."} },
  "state": "resolved", "note": "the weakness was present before ..." }
```

Fewer than two runs → `422`; not `verification_pending` → `422`.

### GET `/api/tasks/{id}/remediation/timeline?limit=50`

```json
{ "task_id": 12, "verifications": [ "...": "..." ], "generated_at": "..." }
```

---

## 5. Detection validation

Connector kinds: `siem | edr | xdr | ids_ips | waf | firewall | endpoint_log |
app_audit | auth_log | file_import`.

Capabilities: `auth_events | web_alerts | network_events | endpoint_events |
app_audit | file_events`.

Statuses: `detected | partially_detected | not_detected | telemetry_missing |
integration_unavailable | inconclusive`.

MITRE techniques: T1595, T1595.002, T1190, T1110, T1110.001, T1046, T1083,
T1592.

Scenarios: `auth-failure-burst`, `benign-scan-probe`, `canary-file-access`
(fixture-only), `test-connection`, `validation-request`.

### GET `/api/detection/connectors`

```json
{ "connectors": [ { "id": 1, "name": "lab-siem", "kind": "siem", "enabled": true,
                    "capabilities": ["auth_events","web_alerts"],
                    "config": {}, "created_at": "...", "updated_at": "..." } ],
  "kinds": [ { "kind": "siem", "capabilities": ["auth_events","..."] } ],
  "scenarios": [ { "id": "auth-failure-burst", "name": "...", "technique": "T1110.001",
                    "expected_telemetry": ["authentication_failure"],
                    "required_capabilities": ["auth_events"], "risk": "low",
                    "safety": "...", "requires_authorization": true, "fixture_only": false } ],
  "techniques": [ { "id": "T1110.001", "name": "Password Guessing",
                     "tactic": "Credential Access", "sub_technique": "T1110" } ],
  "note": "a disabled connector or a missing capability produces an explicit unavailable/missing result, never a failed detection" }
```

### PUT `/api/detection/connectors/{name}`

Body: `{ "kind": "siem", "enabled": true, "capabilities": ["auth_events"], "config": { "index": "alerts-*" } }`

The name comes from the path. `capabilities` is filtered to those the kind can
supply; empty means the kind defaults. `config` is non-secret metadata only.
Unknown kind or empty capabilities → `422`.

```json
{ "connector": { "...": "..." },
  "note": "configuration is non-secret metadata only; store credentials in the secret store" }
```

### GET `/api/tasks/{id}/detections?limit=200`

```json
{ "task_id": 12,
  "runs": [ { "id": 5, "scenario_id": "auth-failure-burst", "technique": "T1110.001",
              "connector_name": "lab-siem", "status": "detected", "activity_ref": "...",
              "expected": ["authentication_failure"], "observed": ["authentication_failure"],
              "missing": [], "evidence": [...], "latency_ms": 1200,
              "confidence": 0.9, "reason": "...", "created_by": "admin", "created_at": "..." } ],
  "coverage": { "runs": 1, "detected": 1, "partially_detected": 0, "not_detected": 0,
                "telemetry_missing": 0, "integration_unavailable": 0, "inconclusive": 0,
                "detection_rate": 100, "detection_rate_basis": 1,
                "average_latency_ms": 1200,
                "techniques": [ { "technique": "T1110.001", "name": "Password Guessing",
                                   "tactic": "Credential Access", "runs": 1, "detected": 1,
                                   "partial": 0, "not_detected": 0,
                                   "telemetry_missing": 0, "integration_unavailable": 0,
                                   "state": "detected" } ],
                "missing_telemetry": [], "repeated_failures": [] } }
```

### GET `/api/tasks/{id}/detections/coverage`

```json
{ "task_id": 12, "coverage": { "...": "..." } }
```

### POST `/api/tasks/{id}/detections/evaluate`

Body:

```json
{
  "scenario_id": "auth-failure-burst",
  "connector_id": 1,
  "connector_name": "lab-siem",
  "activity": { "ref": "hydra/login", "run_id": 88, "executed": true,
                "started_at": "2026-11-22T10:00:00Z",
                "ended_at": "2026-11-22T10:05:00Z",
                "marker": "devnox-test-abc" },
  "events": [ { "time": "2026-11-22T10:01:00Z", "source": "auth_log",
                "kind": "authentication_failure", "rule": "failed-login-threshold",
                "alert": true, "marker": "devnox-test-abc" } ]
}
```

* `activity.run_id`, when present, must belong to the task; a non-completed run
  is treated as not executed.
* At most 5 000 events; body capped at 8 MiB.
* Unknown scenario → `404`; invalid body → `400`.

Response:

```json
{ "task_id": 12,
  "result": { "scenario": "auth-failure-burst", "scenario_name": "...",
              "technique": "T1110.001", "tactic": "Credential Access",
              "connector": "lab-siem", "status": "detected",
              "expected": ["authentication_failure"],
              "observed": ["authentication_failure"], "missing": [],
              "evidence": [...], "latency_ms": 1200, "confidence": 0.9,
              "reason": "..." },
  "run": { "...": "..." },
  "coverage": { "...": "..." },
  "note": "a verdict comes only from the supplied telemetry; ..." }
```

---

## 6. Strategy (D5 additions)

Existing endpoints (`GET /strategy`, `POST /strategy/generate`,
`POST /strategy/refresh`, `GET /strategy/intelligence`, `GET /strategy/history`,
`GET /strategy/decisions`, `POST /strategy/control`, `POST /strategy/approve`)
keep their contracts. The payload gained:

```json
{
  "context_digest": "hex",
  "context_notes": ["nuclei/scan: unverified weakness evidence makes scan validation the next useful step"],
  "explanation": {
    "action": "run", "tool_id": "nuclei", "operation": "scan",
    "why": "...", "evidence": ["..."],
    "alternatives": [ { "tool_id": "httpx", "operation": "probe",
                        "rejected_because": "deferred: the chosen operation's evidence can justify or retire it" } ],
    "prerequisites": ["the task target gate and scope must admit the operation", "..."],
    "risk": "...", "expected_result": "...",
    "change_triggers": ["..."], "context_digest": "hex", "generated_at": "..."
  }
}
```

`explanation` is `null` when no decision exists. `context_notes` lists only the
reorders that actually happened. `POST /strategy/control` and
`POST /strategy/approve` are unchanged; approvals still do not dispatch.

---

## 7. Vocabulary reference

| Vocabulary | Values |
| --- | --- |
| Intel class | `confirmed`, `strong_inference`, `weak_inference`, `contradicted`, `unknown` |
| Intel change | `added`, `removed`, `class_changed`, `evidence_changed` |
| Path state | `hypothesized`, `partially_validated`, `validated`, `rejected`, `blocked`, `unknown` |
| Verification method | `passive`, `non_invasive`, `isolated_proof` |
| Verification outcome | `confirmed`, `likely`, `not_reproduced`, `inconclusive`, `not_applicable`, `blocked`, `failed` |
| Remediation state | see §4 |
| Remediation comparison | `fully_fixed`, `partially_reduced`, `not_fixed`, `regression`, `unverifiable` |
| Detection status | see §5 |
