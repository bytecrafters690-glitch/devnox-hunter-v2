# Milestone D — Continuous Validation Architecture

Status: implemented and validated at development level on Windows 11 + PostgreSQL 16.
Date: 2026-11-22. This document describes what exists in the repository; it is not a
production-readiness claim.

## 1. Purpose and scope

Milestone D adds a continuous loop on top of the Milestones A/B/C platform:

```
Understand → Discover → Correlate → Reason → Strategize → Validate → Verify → Report → Reassess
```

| Engine | Package | Responsibility |
| --- | --- | --- |
| D1 Target intelligence | `strategy` (`understanding.go`, `intel.go`) | Evidence-provenanced items, verification classes, stable digest, snapshot diffing |
| D1 Attack paths | `attackgraph` (`attackgraph.go`, `paths.go`, `validate.go`) | Identity/permission/asset graph, Dijkstra paths, explicit path states, weighted scoring |
| D2 Exploit verification | `verification` (`verification.go`, `adapters.go`), `agent/verification_tool.go` | Adapter catalogue, safety gates, explicit outcome vocabulary, metadata persisted with each run |
| D3 Remediation | `remediation` (`lifecycle.go`, `remediation.go`) | 11-state lifecycle, evidence-based recommendations, before/after comparison |
| D4 Detection validation | `detection` (`detection.go`) | Connector/capability model, MITRE ATT&CK catalogue, safe scenarios, deterministic evaluation and coverage |
| D5 Strategy integration | `strategy/context.go`, `server/strategy_context.go` | Deterministic context that reorders the existing selection and explains the decision |

Non-goals that remain non-goals: no second planner, no second tool runner, no
automatic exploitation, no automatic finding confirmation, no automatic
resolution, no live SIEM/EDR querying, no defensive-control bypass.

## 2. Layering

The milestone follows the repository's existing pure-engine / serving-adapter split.

```
┌──────────────────────────────────────────────────────────────────────┐
│  Next.js dashboard (web/)                                            │
│  /function/validation  (new)     /function/strategy (D5 card)        │
└───────────────▲──────────────────────────────────────────────────────┘
                │ read-only JSON + explicit operator actions
┌───────────────┴──────────────────────────────────────────────────────┐
│  server/ (HTTP adapters only)                                        │
│  intelligence_api.go  detection_api.go  remediation_api.go           │
│  strategy_context.go  integration_api.go (adapter catalogue)         │
│  strategy.go / execution.go (D5 refine + explanation)                │
└───────────────▲──────────────────────────────────────────────────────┘
                │ load rows, persist derivations, render views
┌───────────────┴──────────────────────────────────────────────────────┐
│  db/ (persistence, migration 0016–0020)                              │
│  intel_snapshots.go attack_paths.go remediation.go detection.go      │
└───────────────▲──────────────────────────────────────────────────────┘
                │ pure inputs / outputs
┌───────────────┴──────────────────────────────────────────────────────┐
│  Pure engines                                                        │
│  strategy (understanding, intel, context)                            │
│  attackgraph (graph, paths, validation)                              │
│  verification (probes, adapters)   remediation (lifecycle)           │
│  detection (evaluation, coverage)                                    │
└──────────────────────────────────────────────────────────────────────┘
```

Every engine takes plain structs and returns plain structs. No engine opens a
socket, reads the database or sends HTTP, so every rule is unit-testable without
infrastructure (and the tests do exactly that).

## 3. Data flow

### 3.1 Understanding and its digest

`strategy.BuildUnderstanding(Input)` classifies each recorded property and
finding into one of `confirmed`, `strong_inference`, `weak_inference`,
`contradicted`, `unknown`. Each item carries source, method, first/last
observation and confidence.

The digest hashes the decision-relevant content and **excludes last-seen
timestamps**. Re-observing the same facts therefore produces the same digest and
does not create a new snapshot (`SaveIntelSnapshot` is unique on
`(task_id, digest)`). `CompareUnderstanding` reports per-item changes, and
`RelevantChanges` marks only those that can alter a decision. The refresh
response exposes `created=false` and `strategy_warranted=false` when nothing
decision-relevant changed.

### 3.2 Attack paths

`attackgraph.Build` derives nodes and edges from assets, hosts, services,
endpoints, credentials and findings. Only recorded edges become graph edges;
speculation is not an edge. `Assess` enumerates entry→target routes and assigns
one of `hypothesized`, `partially_validated`, `validated`, `rejected`, `blocked`,
`unknown`:

* `validated` requires every weakness edge on the route to be backed by a
  confirmed verification run — the existence of findings alone is never enough;
* rejected/blocked findings are excluded from strength and listed separately;
* the risk score is a weighted sum with an explicit per-factor breakdown
  (`score_breakdown`), so every number in the UI is explainable;
* the path signature is topology-based, so ranks and scores can change without
  creating a "new" path.

`UpsertAttackPath` stores the current state per `(task_id, signature)`; state
transitions append to `attack_path_events` only when the state actually changes.
Read endpoints never write.

### 3.3 Verification outcomes

`verification.OutcomeOf` maps the engine state to the explicit vocabulary
`confirmed | likely | not_reproduced | inconclusive | not_applicable | blocked |
failed`. A refusal is `blocked`, a timeout/failure is `failed`; neither is ever
reported as "not reproduced". New runs persist adapter, method, risk and
confidence alongside the existing `finding_verifications` row. Pre-D runs read
back with empty metadata and are mapped at read time.

### 3.4 Remediation lifecycle

Eleven states (`open`, `recommended`, `approved`, `in_progress`, `applied`,
`verification_pending`, `resolved`, `partially_resolved`, `reopened`,
`risk_accepted`, `unable_to_verify`). `Transition` validates operator actions and
can never produce `resolved` or `partially_resolved`. Only
`VerificationState(cur, comparison)` — reached through the verification endpoint
after two recorded runs exist — can do that:

| Comparison outcome | State |
| --- | --- |
| `fully_fixed` | `resolved` |
| `partially_reduced` | `partially_resolved` |
| `not_fixed`, `regression` | `reopened` |
| `unverifiable` | `unable_to_verify` |

A missing or failed check yields `unverifiable`, never "fixed". Each action and
comparison appends to `remediation_events`, so the lifecycle is auditable.

### 3.5 Detection validation

`detection.Evaluate` applies a fixed order that encodes the safety contract:

1. connector disabled/missing → `integration_unavailable`;
2. connector lacks a required capability → `telemetry_missing`;
3. activity not executed → `inconclusive`;
4. no matching event inside the activity window → `telemetry_missing`;
5. alert events present → `detected` (or `partially_detected` if an expected
   class is absent);
6. telemetry exists but contains no alert → `not_detected`.

`BuildCoverage` excludes unavailable/missing/inconclusive runs from
`detection_rate_basis`, so a missing integration can never look like a bypass.
Telemetry is operator-supplied (JSON import); the engine performs no network
access.

### 3.6 Strategy integration (D5)

`server/strategy_context.go` loads understanding, stored paths, latest
verification outcomes, remediation states and detection coverage into
`strategy.Context`. `strategy.Refine` may **reorder** operations the Milestone A
planner already selected, adding per-selection reasons and a version-reason
note. It cannot add, remove or re-budget anything. `ExplainDecision` renders the
"why" (evidence, prerequisites, risk, expected result, alternatives, change
triggers, context digest). Two responses expose it: the strategy payload
(`explanation` when a decision exists) and the execution decision log.

The context digest excludes timestamps, so polling does not churn versions.

## 4. Preservation and safety invariants

| Invariant | Enforcement |
| --- | --- |
| One planner | D5 only calls `strategy.Refine`; no new selection logic |
| One runner | No new execution path; remediation/verification use the existing `verify_finding` tool and admission pipeline |
| No auto-exploit | Verification execution still requires the existing target gate, scope, approvals and POE policy |
| No auto-validation | A scan finding alone remains `hypothesized`; only recorded verification evidence validates an edge |
| No auto-resolution | `Transition` has no path to `resolved`; only recorded comparisons may resolve |
| No fake detection | Missing connector/capability/telemetry has its own status, never `not_detected` |
| Additive schema | Migrations 0016–0020 only add tables/columns/indexes; FKs cascade only on parent deletion |
| Immutable migrations | 0016–0020 are new; 0001–0015 unchanged |
| Non-secret connector config | `detection_connectors.config` documented as non-secret; credentials belong to the secret store |
| Bounded input | Connector body 128 KiB, transition 64 KiB, verify 32 KiB, telemetry 8 MiB / 5 000 events |

## 5. Implementation status

| Area | Status | Notes |
| --- | --- | --- |
| D1 intelligence + digest + snapshots | Implemented, unit- and HTTP-tested | Read endpoints are side-effect free |
| D1 attack paths + persistence + events | Implemented, unit- and HTTP-tested | Scoring is deterministic |
| D2 adapter catalogue + outcome metadata | Implemented, unit- and HTTP-tested | Catalogue is metadata; execution uses the existing verification engine |
| D2 isolated-proof fixtures | Partial | `fixture_reflection` adapter is described; no fixture runner is added by D |
| D3 lifecycle + comparison + events | Implemented, unit- and HTTP-tested | No scheduler; verification is operator-initiated |
| D4 connectors + scenarios + coverage | Implemented, unit- and HTTP-tested | Import-only telemetry; no live connectors |
| D4 live SIEM/EDR/IDS adapters | Not implemented | Out of scope by design; import and file connectors are the supported path |
| D5 context refine + explanation | Implemented, unit- and HTTP-tested | Reorders only; digest excludes time |
| D6 UI | Implemented; build/type/i18n verified | No browser E2E session was performed |
