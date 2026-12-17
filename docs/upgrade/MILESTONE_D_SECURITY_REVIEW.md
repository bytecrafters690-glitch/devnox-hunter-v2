# Milestone D — Security Review

Date: 2026-11-22
Scope: all Milestone D code (`attackgraph`, `detection`, `remediation`,
`verification/adapters.go`, `strategy/understanding.go`, `strategy/context.go`,
`db/intel_snapshots.go`, `db/attack_paths.go`, `db/detection.go`,
`db/remediation.go`, `server/intelligence_api.go`, `server/detection_api.go`,
`server/remediation_api.go`, `server/strategy_context.go`, migration 0016–0020,
and the dashboard additions).

This is a design and code review, not a penetration test. It states what is
enforced and what remains a residual risk.

## 1. Safety posture

Milestone D is deliberately a **read-and-record** layer. It derives conclusions
from rows the platform already recorded, records operator statements and
operator-supplied telemetry, and reuses the existing execution path for the only
network activity it can cause (verification through `verify_finding`).

It does not add:

* a new exploit engine or payload library;
* a new tool runner or scheduler;
* persistent access, credential harvesting, data exfiltration, lateral movement
  or evasion logic;
* any code path that confirms a finding from an exit code or a scan report;
* any code path that resolves a finding from an operator "applied" mark;
* any outbound query to a SIEM/EDR/XDR/IDS/WAF/firewall.

## 2. Authentication and authorization

* Every Milestone D route is registered on the same `http.ServeMux` and served
  through `s.cors(s.requireAuth(mux))` (`server/server.go:1184`). There is no new
  unauthenticated endpoint.
* Findings and records are always scoped by task: transition and verify handlers
  re-check `finding.TaskID == task`, returning `409` on mismatch. Detection
  activity run IDs are checked against the task (`GetTaskToolRun`).
* Connector configuration is global (system-scoped), like other integration
  settings; it contains non-secret metadata only.

## 3. Target gate and egress controls

The only Milestone D network path is the pre-existing `verify_finding` tool. It
was not weakened:

* `verificationSender.Do` calls `intercept.GateRenderedURL` before sending
  (`agent/verification_tool.go`);
* redirects go through `intercept.RedirectCheck`;
* connections use `intercept.PinnedDialer` and the egress governor;
* a platform refusal becomes `RefusedError`, which maps to `blocked` — it is
  never presented as a target verdict;
* intrusive probes require the engine's explicit `ApproveIntrusive` /
  `ApproveOOB` flags, and `http_timing` / `http_oob` are marked
  `allowed_for_agent=false` unless approved.

Intelligence, attack-path derivation, remediation recommendations and detection
evaluation make **no** network calls.

## 4. No automatic trust escalation

| Attack | Control |
| --- | --- |
| Scanner says "vulnerable" → path validated | `Assess` requires confirmed verification evidence on every weakness edge; an unverified finding yields at most `hypothesized` |
| Exit code / tool success → finding confirmed | No Milestone D code writes a finding state; verification remains the only confirmation path and is deterministic |
| Operator marks applied → resolved | `Transition` cannot produce `resolved`/`partially_resolved`; only `VerificationState` after two stored runs can |
| Failed retest → "fixed" | `Compare` maps missing/failed evidence to `unverifiable`; `Checked()` requires an evidence-carrying, conclusive observation |
| Missing SIEM → "not detected" | Disabled connector → `integration_unavailable`; missing capability/telemetry → `telemetry_missing`; only real telemetry without an alert is `not_detected` |
| LLM or dashboard adds operations | D5 only reorders the Milestone A selection; `Refine` performs a stable sort over the existing slice and never changes budget/depth |

## 5. Input validation and resource bounds

| Endpoint | Bound | Validation |
| --- | --- | --- |
| `PUT /detection/connectors/{name}` | 128 KiB | Name required; kind checked against the closed set; capabilities filtered to those the kind can supply; config must be valid JSON |
| `POST .../remediation` | 64 KiB | Action checked by `remediation.Transition`; illegal transitions → 422 |
| `POST .../remediation/verify` | 32 KiB | Requires `verification_pending` and ≥2 runs |
| `POST .../detections/evaluate` | 8 MiB, ≤5000 events | Scenario must exist; activity run must belong to the task; non-completed run treated as not executed |
| `GET .../attack-paths/events`, `/detections`, `/remediation/timeline` | `limit` parameter with defaults | SQL uses parameters; limits are clamped by the DB layer |

All SQL in the new DB files uses `$n` placeholders. No string interpolation of
user input into SQL was introduced.

## 6. Data protection

* Evidence and telemetry stored by Milestone D can be sensitive (request
  evidence, log lines). They live in the existing PostgreSQL database and inherit
  its access controls; they are not encrypted at rest by this milestone. This
  matches the platform's existing handling of verification evidence, but should
  be considered during deployment (encrypted volume / restricted DB access).
* `detection_connectors.config` is documented and validated as non-secret. The UI
  states that credentials belong in the secret store. No credential field is
  added.
* Verification evidence continues to be redacted by the existing engine
  (`redactHeader`, credential headers) before storage.
* API responses do not include secret material; logs mention IDs and states only.

## 7. Integrity and concurrency

* Remediation transitions are conditional on the expected current state
  (`TransitionRemediation`), preventing two operators from advancing the same
  record twice; the API returns `409` and asks the operator to reload.
* Intelligence snapshots are unique on `(task_id, digest)`, preventing duplicate
  history from polling.
* Attack-path state changes append exactly one event per real transition;
  inserts never "upgrade" a route.
* Detection runs are append-only; coverage is recomputed from rows, so deleting
  or disabling a connector cannot retroactively turn history into a failure.

## 8. Residual risks

| Risk | Severity | Note |
| --- | --- | --- |
| Imported telemetry may contain sensitive data | Medium | Operator responsibility; stored as supplied. Restrict DB access and prefer redacted exports. |
| Global connector configuration editable by any authenticated admin | Low | Existing authorization model has no per-integration roles; same as other system settings. |
| Verification timing probe is host-timing dependent | Low | Engine marks it `inconclusive`/`rejected` rather than guessing; unit test `TestTimingConfirmed` is sensitive to host load (observed flake). |
| D4 performs no live connector authentication | Informational | By design; file import is the only telemetry source, so there is no stored credential to leak. |
| UI refresh endpoints are manual | Informational | No background job runs them; a malicious authenticated user can only create derivations from data they can already read. |
| Attack-path scoring weights are heuristic | Low | Every factor is shown with its effect and "why", so an operator can challenge a ranking. |

## 9. Recommendations before production

1. Document retention/redaction policy for `detection_runs.evidence` and
   verification evidence; consider column encryption if regulatory scope demands it.
2. Add per-role authorization for connector configuration if multi-tenant
   operation is planned.
3. Run the timing verification suite on a quiet host or exclude
   `http_timing` from CI gating; treat host-induced failures as environmental.
4. Keep the target gate enabled for all tasks before enabling remediation
   verification, since retests send real requests.
5. Review attack-path scoring weights against your risk methodology and record
   any local changes as configuration, not as silent code edits.
