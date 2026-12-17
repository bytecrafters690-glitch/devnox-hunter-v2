# DEVNOX HUNTER Phase 9 — Operational API Reference

Dashboard-triggered operations added in Phase 9. Every endpoint dispatches an
existing DEVNOX HUNTER agent tool; none of them introduces a second scanner, verifier or
sequencer.

- Base path: `/api`
- Authentication: the same `Authorization: Bearer <JWT>` used by every other API
  route (all routes below sit inside `requireAuth`). A missing or invalid token
  returns `401`.
- Task resolution: `{task_id}` must be a task known to the running manager.
  Unknown task → `404 {"error":"task not found"}`. The task's own store, target
  gate, capture and work directory are used; there is no way to point an
  operation at another task's data.
- Request bodies are limited to 256 KiB (`http.MaxBytesReader`); a larger or
  malformed body returns `400 {"error":"invalid request body"}`.
- Errors use the existing `writeErr` shape: `{"error": "<message>"}`.

---

## 1. Job object

`operation_jobs` is the durable lifecycle and audit row. Secret material is never
stored in it: `result` is a redacted summary and `error` is a short message.

```json
{
  "id": "42",
  "job_id": "42",
  "task_id": "7",
  "kind": "secret_scan",
  "target": ".",
  "status": "running",
  "progress": "",
  "result_ref": "",
  "result": null,
  "error": "",
  "requested_by": "operator",
  "created_at": "2026-11-21T16:20:40Z",
  "started_at": "2026-11-21T16:20:40Z",
  "completed_at": null
}
```

- `kind`: `verify_finding` | `secret_scan` | `dependency_scan` | `http_sequence`
- `status`: `queued` → `running` → one of `completed` | `failed` | `cancelled` |
  `rejected`
- IDs are serialized as JSON strings (consistent with other task-scoped IDs).
- `dedup_key` is internal and never returned.

Lifecycle guarantees:

- A job row is inserted before any work starts; the insert is the dispatch.
- Only a `queued` job can move to `running`; a job cancelled first is never
  started.
- A terminal write only applies to a `queued`/`running` row, so a late write
  cannot resurrect a cancelled job.
- On server start, rows left `queued`/`running` by a dead process are marked
  `failed` with `"interrupted by a server restart"`.

---

## 2. Dispatch endpoints

### 2.1 `POST /api/tasks/{task_id}/findings/{finding_id}/verify`

Runs the existing `verify_finding` tool for one finding of this task.

Request:

```json
{
  "baseline": {
    "method": "GET",
    "url": "https://target.example/profile?user=1",
    "headers": { "Accept": "text/html" }
  },
  "test": {
    "method": "GET",
    "url": "https://target.example/profile?user=1'"
  },
  "probe": "error_differential",
  "vuln_class": "sqli",
  "parameter": "user",
  "parameter_in": "query",
  "payload": "'",
  "marker": "ARTEX_MARKER",
  "error_signatures": ["SQL syntax"],
  "redirect_host": "",
  "proof_contains": "",
  "min_delay_ms": 0,
  "approve_intrusive": false,
  "approve_oob": false,
  "timeout_ms": 15000,
  "max_requests": 8
}
```

- `baseline` is optional **only when the finding already has bound proof
  traffic**: the server rebuilds a control request from the first bound exchange
  in role order `verification` → `proof` → `baseline` → `supporting`. Only
  non-credential headers (`Accept`, `Accept-Language`, `Content-Type`,
  `X-Requested-With`) are carried over; cookies and authorization headers are
  never replayed.
- No baseline and no bound traffic → `400`.
- The finding must exist (`404`) and belong to `{task_id}` (`409`).
- Concrete baseline/test URLs are pre-checked against the task's target gate;
  refusal → `403` with the gate's message. The tool re-checks every rendered
  request and every redirect at run time.
- `probe` is one of the existing verification probes (`reflection`,
  `open_redirect`, `error_differential`, `timing`, `differential`, `oob`);
  omitted, the tool picks the probe for the vuln class.

Response `202 Accepted` (new job) or `200 OK` (an identical job is already
queued/running — nothing is dispatched twice):

```json
{
  "job_id": "42",
  "finding_id": "118",
  "task_id": "7",
  "status": "queued",
  "kind": "verify_finding",
  "deduplicated": false
}
```

Dedup key: `finding:<finding_id>`.
Job result on completion: `verification_id`, `finding_id`, `state`, `probe`,
`poe`, `requests`, `error` (when any), `finding` (the updated finding view);
`result_ref` is the verification id. The verification is persisted by the
existing verification path, not by this endpoint.

Time limit: 3 minutes.

### 2.2 `POST /api/tasks/{task_id}/scans`

Runs `secret_scan` or `dependency_scan` against the task's **workspace** (the
agent run directory). Scans are workspace-local by design; there is no arbitrary
target/target-host parameter, because the existing tools do not accept one.

Request:

```json
{
  "tool": "secret_scan",
  "path": ".",
  "lockfiles": [],
  "options": { "offline": false, "download_offline_databases": false }
}
```

- `tool`: `secret_scan` | `dependency_scan`; anything else → `400`.
- `path`: relative to the task run directory, default `.`. Absolute paths, drive
  letters, NUL bytes, `..` segments and paths over 1024 bytes → `400`. The
  tools' `os.Root` confinement remains the enforcing layer.
- `lockfiles`: at most 50, each validated like `path` (used by
  `dependency_scan`; an empty list lets the scanner discover manifests).
- `options.offline` / `options.download_offline_databases`: passed through
  unchanged to the existing dependency scanner. `download_offline_databases`
  performs the scanner's own documented network fetch; nothing else in this
  operation calls out.
- `record_findings` is always `true`: results flow through the existing finding
  recorder and dedup rules, so the dashboard never fabricates findings.

Response `202` / `200`:

```json
{
  "job_id": "43",
  "task_id": "7",
  "tool": "secret_scan",
  "path": ".",
  "status": "queued",
  "deduplicated": false
}
```

Dedup key: `<tool>|<path>|<joined lockfiles>|<offline>`.
Job result on completion (safe summary only): `status`, `status_reason`,
`rule_count`, `files_scanned`, `files_skipped`, `findings_found`,
`severity_counts`, `truncated`, `packages_scanned`, `scanner_version`,
`vulnerabilities_found`, and `recorded_findings_count`,
`existing_findings_count`, `unscored_count`, `manifests_count`.
No secret values, file contents or request data are stored.

Time limit: 15 minutes.

### 2.3 Saved HTTP sequences

A saved sequence is a reusable step template. The spec is sealed at rest with
the same key used for other secrets; run-time variables are supplied per run and
never persisted.

#### `POST /api/tasks/{task_id}/http-sequences`

```json
{
  "name": "login then read profile",
  "description": "session flow",
  "timeout_ms": 5000,
  "steps": [
    {
      "method": "POST",
      "url": "https://target.example/login",
      "headers": { "Content-Type": "application/x-www-form-urlencoded" },
      "body": "user=alice&pass={{password}}",
      "extract": { "session": "session=([a-z0-9]+)" }
    },
    {
      "method": "GET",
      "url": "https://target.example/profile",
      "headers": { "Cookie": "sid={{session}}" }
    }
  ]
}
```

- `name` required, ≤200 bytes; `description` ≤2 KiB; spec ≤256 KiB; at most
  20 steps (`httpseq.DefaultLimits`), ≤200 headers per step, ≤2 MiB per body,
  ≤32 extractions per step. Templates use `{{name}}`.
- Concrete step URLs are gate-checked before saving (`403` on refusal). A URL
  containing `{{` is deferred to run time, where the tool renders it and gates
  every request; the tool also enforces the absolute-http(s) rule itself.
- `timeout_ms` 0–60000.
- Stored form: `{"steps": [...], "timeout_ms": N}` sealed as a secret column.
  `hosts` (deduplicated lower-case static host names) and `step_count` are kept
  for listing.

Response `201`:

```json
{
  "sequence": {
    "id": "5",
    "task_id": "7",
    "name": "login then read profile",
    "description": "session flow",
    "hosts": ["target.example"],
    "step_count": 2,
    "created_by": "operator",
    "created_at": "2026-11-21T16:20:40Z",
    "updated_at": "2026-11-21T16:20:40Z"
  }
}
```

#### `GET /api/tasks/{task_id}/http-sequences`

Returns `{"sequences": [...]}` (metadata only — no spec).

#### `GET /api/tasks/{task_id}/http-sequences/{sequence_id}`

Returns the same metadata plus a **redacted** spec:

```json
{
  "sequence": {
    "id": "5",
    "...": "metadata as above",
    "spec": {
      "steps": [
        {
          "method": "POST",
          "url": "https://target.example/login",
          "headers": ["Content-Type"],
          "headers_sealed": true,
          "body_bytes": 27,
          "extract": ["session"]
        }
      ],
      "timeout_ms": 5000
    }
  }
}
```

- Header **values** are never returned (names only; `headers_sealed` says values
  exist).
- Bodies are reported by size only.
- URL userinfo and credential-looking query parameters (`token`, `key`,
  `session`, `password`, `code`, `sig`, …) are masked in step URLs and in run
  results.
- An unreadable stored spec returns `{"steps":[],"timeout_ms":0,"unreadable":true}`
  instead of partial data.

#### `DELETE /api/tasks/{task_id}/http-sequences/{sequence_id}`

`200 {"deleted":true,"sequence_id":"5"}` or `404`.

All three endpoints are scoped to `{task_id}`: another task's id in the path
returns `404` for get/delete/run.

#### `POST /api/tasks/{task_id}/http-sequences/{sequence_id}/run`

```json
{ "variables": { "password": "hunter2" }, "timeout_ms": 8000 }
```

- Refused with `409` when traffic capture is off: a run that records no exchange
  could not become evidence, so it is not dispatched.
- Variables are validated with the stored steps (names, sizes, 64 max). They are
  used for this run only.
- URLs are gate-checked after rendering with the supplied variables; refusal →
  `403`.
- Response `202` / `200`:

```json
{
  "job_id": "44",
  "sequence_id": "5",
  "task_id": "7",
  "status": "queued",
  "kind": "http_sequence",
  "deduplicated": false
}
```

Dedup key: `sequence:<sequence_id>`.
Job result: `completed`, `variables` (names only), `steps` (safe per-step view:
index, method, redacted URL/location, status, duration, content type, body
bytes, truncation flag, redacted preview, cookie names, extracted variable
names, traffic id, recorded flag, error), and `stopped_at`/`error` when the
sequence stopped early. A sequence that stops early is stored as `failed` with
its partial step evidence.

Time limit: 5 minutes.

---

## 3. Job status endpoints

### `GET /api/tasks/{task_id}/operations?limit=50`

Newest first, `limit` 1–200 (default 50). Returns `{"jobs":[<job>...]}`.

### `GET /api/tasks/{task_id}/operations/{job_id}`

Returns the job object. `400` for a non-numeric id, `404` when the id does not
belong to this task (cross-task reads are indistinguishable from missing rows).

### `POST /api/tasks/{task_id}/operations/{job_id}/cancel`

- A `queued` job becomes `cancelled` immediately.
- A `running` job has its context cancelled; the runner records `cancelled` with
  `"cancelled by the operator"`. Cancellation is cooperative: tools stop at
  their next request boundary.
- A terminal job is returned unchanged (`200`), never rewritten.
- `404` for unknown/cross-task ids.

The response is the job object.

---

## 4. Security controls (server side)

| Control | Where |
| --- | --- |
| JWT on every route | existing `requireAuth` middleware |
| Task ownership | `s.m.Task(pathID)`; operations only use that task's store/ID/gate/work dir |
| Finding/task relationship | `finding.TaskID` must equal the path task (`409` otherwise) |
| Target authorization | `gatePrecheck` before dispatch + `intercept.GateRenderedURL` on every rendered request and redirect inside the reused tools |
| Egress governance | the tools keep their normal proxy/pinned-dialer/egress path; the job runner adds no direct HTTP client |
| Input limits | 256 KiB body cap; httpseq limits; name/description/spec caps; relative-path validation |
| Duplicate dispatch | partial unique index `(task_id, kind, dedup_key) WHERE status IN ('queued','running') AND dedup_key <> ''` + `ON CONFLICT DO NOTHING`; duplicates return the existing job with `deduplicated:true` |
| Timeouts | per-operation contexts (3/15/5 minutes) |
| Cancellation safety | only queued→cancelled in SQL; terminal writes guarded by `status IN ('queued','running')` |
| Restart honesty | startup sweep fails orphaned jobs |
| Redaction | sealed sequence specs; header-name-only views; size-only bodies; masked sensitive query values and userinfo; safe-baseline header allowlist; result summaries pick an explicit field allowlist; spec/result size caps |
| Audit | `requested_by` = JWT subject, timestamps, target, dedup key, terminal status |

No frontend validation is trusted: the dashboard only calls these endpoints; all
scope, target, task and finding checks happen here.
