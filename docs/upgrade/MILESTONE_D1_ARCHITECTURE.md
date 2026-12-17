# Milestone D.1 — Architecture

Status: implemented and test-verified on a Windows 11 host against a live
PostgreSQL instance. Live SIEM integration is implemented and protocol-tested
against in-process fixtures; it is **unverified against a real Sentinel,
Splunk, Elastic Security or Defender tenant** (see the test report).

This document describes the five capabilities delivered under Milestone D.1 and
how they fit the existing ARTEX architecture. It supersedes nothing: every
prior contract (Target Gate, scope validation, admission, the tool runner,
egress policy, redaction, audit) is reused unchanged.

---

## 1. Design rule: pure engines, thin adapters, one execution path

| Layer | Packages | Responsibility |
| --- | --- | --- |
| Pure derivation | `attackgraph`, `verification`, `remediation`, `detection`, `strategy` | Decide model output from inputs. No I/O, no tool dispatch, no clock except what is passed in. |
| Persistence | `db` | Loads facts, stores derivations, audit rows and jobs transactionally. |
| Serving | `server` | Authenticated HTTP adapters, task lookup, persisted reads, explicit refresh writes. |
| Execution | existing `agent` sender + intercept/Target Gate | The only network path for verification traffic. |

No new execution pipeline exists. Retests and verifications go through
`verification.Run` with `agent.VerificationSender(m.ProxyAddr(), m.ProxyCACert())`
and a per-request `intercept.WithTaskContext` / `WithTargetScope` gated context,
exactly like agent-issued probes. The detection connector is read-only by
construction (see §6) and its credentials never enter a tool run.

## 2. Typed attack graph (capability 1)

Package `attackgraph` (`attackgraph.go`, `entities.go`, `validate.go`) builds a
typed, provenance-bearing graph from recorded facts:

* **Entity kinds**: host/asset, service/port, web app/endpoint, vulnerability/
  finding, identity, `iam_role`, `permission`, `group`, `trust`, `control`,
  `boundary`, `cloud_resource`.
* **Relationship types** (closed vocabulary in `entities.go`): `contains`,
  `resolves_to`, `exposes`, `hosts`, `has_finding`, `stores_credential`,
  `has_credential`, `authenticates_to`, `member_of`, `grants`, `can_assume`,
  `trusts`, `protects`, `within_boundary`, `reachable_via`, `covers`,
  `associated_with`.
* **Every entity and edge carries**: stable ID, source (`assets`, `findings`,
  `task_credentials`, `derivation`, `ingest`), confidence, first/last observed,
  state, evidence refs and a human explanation. `validate.go` rejects an entity
  without a stable ID, a known kind, a source, a confidence in range, and
  evidence when the state claims validation.
* **States**: `hypothesized`, `partially_validated`, `validated`, `rejected`,
  `blocked`, `unknown` (also enforced by a DB CHECK constraint).
* **Ranking**: `Build(Input, Limits)` computes entry points (no incoming edges),
  impact targets (`impactOf`: database service/port, stored auth material,
  parameter-carrying endpoint, mutating endpoint, mobile/desktop app), and
  ranks candidate routes. Only a route that contains a **finding** becomes a
  path; a reachability chain with no finding is reported as a note, never as a
  compromise (`TestReachabilityWithoutFindingsIsNotCompromise`).
* **Honesty invariants**: an unverified finding yields a *hypothesis* path with
  `missing_evidence`; `Compromised` requires an independently verified finding.
  Excluded findings (false positive / duplicate / ignored / independently
  retested as fixed) create no edge (`TestExcludedFindingsNeverCreateEdges`).
* **Bounds**: `DefaultLimits` caps assets 5000, findings 2000, credentials 2000,
  entries 100, impacts 300, paths 120, hops 16, nodes 30000, edges 120000.
  `Result.Truncated` is authoritative-absence signalling: when true the
  derivation may have missed a route, so nothing is reconciled as rejected.

**Persistence** (`db/graph.go`, migration `0021_typed_attack_graph.sql`): tables
`graph_entities`, `graph_relationships`, `graph_events`, with indexes on
`(task_id, kind)`, `(task_id, state)`, `(task_id, last_seen)`, edge endpoints
and stable IDs. `ReplaceGraphSnapshot` merges a derivation without losing
history; ingest of explicit identity/control-plane evidence never overwrites a
derived row.

**Serving** (`server/graph_api.go`): `GET /api/tasks/{id}/graph` (filters),
`GET /api/tasks/{id}/graph/events`, `GET /api/tasks/{id}/graph/{stableID...}`,
`POST /api/tasks/{id}/graph/ingest`, `GET /api/tasks/{id}/graph/export`
(`json`, `graphml`, `dot`). Export states in its payload that reachability
alone is never a compromise.

**Frontend**: `web/src/app/(main)/function/attack-graph/` renders the typed
graph from `GET /graph` with `@xyflow/react`; `typed-graph-explorer.tsx` and
`attack-graph-view.tsx` provide details, evidence inspection, state filters,
history and export download. No data is fabricated client-side.

## 3. Attack-path derivation and reconciliation

`server/intelligence_api.go`:

* `deriveAttackPaths(facts)` runs the pure build and attaches evidence.
* `refreshAttackPathsForTask(ctx, taskID)` is the **only** write path for
  paths. It upserts each derived route (`db.UpsertAttackPath`, append-only
  `attack_path_events` on state change), then — only when
  `!derived.Graph.Truncated` — calls `db.RejectAbsentAttackPaths` to mark stored
  routes absent from the fresh derivation as `rejected`, appending a
  `state_change` history event. Evidence, `first_seen`, `last_seen` and the row
  itself are retained; nothing is deleted. Re-derivation reactivates a row if
  its signature reappears (`prev="rejected"`).
* This is the mechanism by which an **independently verified remediation
  recalculates stored risk**: `db.AttackGraphInput` sets `Finding.Retest="fixed"`
  when the newest `remediation_verifications.outcome='fully_fixed'` points at
  the newest `finding_verifications` row, the finding is excluded, the route is
  re-derived without it, and the stored row is reconciled to `rejected`.
* The retest worker calls the same function after applying a comparison, so the
  dashboard converges without a manual refresh.

## 4. Exploit verification (capability 2)

`verification/adapters.go` defines the adapter contract and catalogue:

* **Four separated levels** encoded as `Method`: `passive` (recorded evidence
  only), `non_invasive` (harmless requests), `intrusive` (explicitly gated by
  `RequiresAuthorization`; e.g. error/timing/OOB probes), and
  `isolated_proof` (fixture only, `fixture_reflection`).
* **Outcomes** (`Outcome`): `confirmed`, `likely`, `not_reproduced`,
  `inconclusive`, `blocked`, `requires_approval`, `unsupported`, `failed`,
  `not_applicable`. `OutcomeOf` maps engine states without upgrading them; a
  failed or refused run can never become `confirmed`
  (`TestOutcomeOfMapsEngineStatesWithoutUpgrading`).
* **Fixture runner** (`verification/fixture.go`): starts a loopback HTTP fixture,
  runs a positive and a negative control, records non-verdict outcomes and
  cleans up regardless of verdict. `POST /api/verification/selftest` exposes it.
* Every adapter declares class, method, risk, prerequisites, input/evidence
  schema, what it proves and what it can never prove. The catalogue is
  validated (`TestAdapterCatalogueEncodesSafetyGates`).
* Network traffic always flows through the existing gated sender. Adapters and
  the retest worker never bypass scope, approval or egress.

## 5. Durable remediation retesting (capability 3)

* `remediation/retest.go` owns the vocabulary: schedule kinds `immediate`,
  `delayed`, `scheduled`, `recurring`, `manual`; states `scheduled`, `ready`,
  `running`, `awaiting_approval`, `completed`, `cancelled`, `expired`, `failed`,
  `blocked`; outcomes `fixed`, `still_vulnerable`, `partially_fixed`,
  `inconclusive`, `blocked`, `failed`, `expired`, `cancelled`. `Plan` validation
  bounds adapter, parameter, marker, request cap and timeout; `NextRun`,
  `Backoff`, `ShouldReschedule` are pure.
* Persistence (`db/retests.go`, migration `0022_remediation_retests.sql`):
  table `remediation_retests` with a partial unique index
  `uq_remediation_retests_active (finding_id, dedupe_key)` for active jobs,
  partial due index on `(next_run_at)` for runnable rows, task/finding indexes.
  `ClaimRetests(owner, limit, lease, now)` uses `FOR UPDATE SKIP LOCKED`, honours
  expiry, and leases jobs to an owner; `CompleteRetest` is lease-conditional so
  a cancelled or reclaimed job is never overwritten.
* Worker (`server/retest_worker.go`): ticks every 5 s, leases for 10 min, runs
  with a 3 min timeout. Each execution **revalidates** the task, finding,
  remediation record state, target gate and plan; re-enters a resolved or
  reopened record safely; normalizes the plan, resolves the adapter (refusing
  an unapproved intrusive plan), builds a gated context and runs
  `verification.Run`. It requires a stored **before** run created no later than
  the fix application, stores the **after** run, and only a successful
  comparison writes `resolved`/`partially_resolved`
  (`ApplyRemediationVerification` is the only writer). Refused/failed probes
  refresh the attempt budget with backoff; recurring jobs reschedule.
  Every outcome appends `remediation_events` audit evidence.
* API (`server/retest_api.go`): create/list/get/cancel/reschedule/run. Views
  redact the stored plan (`plan_redacted: true`); the plan's credential headers
  never leave the server. Dedupe returns the existing active job.

## 6. Detection validation (capability 4)

* `detection/detection.go`: scenario framework with five scenarios — 
  `auth-failure-burst`, `benign-scan-probe`, `canary-file-access`,
  `test-connection`, `validation-request` — each carrying version, technique,
  expected telemetry kinds and validation (`TestScenarioContractIsComplete`).
  `Evaluate` orders gates: integration unavailable → capability → activity
  executed → telemetry in window → detection. Statuses: `detected`,
  `partially_detected`, `not_detected`, `telemetry_missing`,
  `integration_unavailable`, `blocked`, `failed`, `inconclusive`. The window is
  `activity.start − 5m … activity.end + 10m`; only marker-matching events count.
* `detection/connectors.go`: real read-only adapters for **Splunk, Elastic
  Security, Microsoft Sentinel and Microsoft Defender**, plus a normalizer to
  `TelemetryEvent{Time, Sourcetype, Host, Alert, Kind, Marker, Fields}`.
  Settings validate product, base URL, TLS, index/search, page size, timeouts,
  retries and minimum query interval; `NewQuerier` refuses unsafe settings
  (`TestNewQuerierRefusesUnsafeSettings`). Queries are bounded (24 h window,
  ≤2000 rows, page caps), authenticated per product, follow only same-origin
  `nextLink` pages, and retry only transient server errors.
* Credentials are sealed with the existing AES-256-GCM secret store under AAD
  `detection_connectors.credentials`, write-only through
  `PUT /api/detection/connectors/{name}/credentials`, never selected by list/get
  and never echoed (`TestDetectionConnectorCredentialsAreSealedAndWriteOnly`).
* Serving (`server/detection_api.go`, `server/detection_connectors.go`):
  inventory, health probe (a disabled connector is unavailable, never healthy),
  evaluation, bounded query with per-query audit
  (`detection_queries`, kept even when blocked/failed), per-run detections and
  ATT&CK coverage. Coverage excludes unavailable/untested runs from the success
  rate basis (`TestCoverageCountsBlockedAndFailedOutsideTheBasis`). The API
  states when the connector is not live-verified.

## 7. Strategy integration (capability 5)

* `strategy/context.go` derives `ContextRecommendation`s of kinds `discovery`,
  `verification`, `retest`, `detection` from the D.1 evidence (paths with
  missing evidence, unverified findings, eligible remediations, detection
  gaps). Each carries `why`, `evidence`, `prerequisites`, `expected_result`,
  `risk`, `authorization` and `alternatives`. `ContextDigest` fingerprints the
  path signature|state|risk, verifications, remediations and detection counts so
  only a real evidence change opens a new version.
* `server/strategy_context.go` loads that context (including rejected paths,
  used ONLY to explain, never to recommend re-validating a rejected route),
  refines the planner's reasons and applies the context. `ApplyContext`
  replaces context objectives and never touches the persisted plan's steps.
  The recommendation never names a tool operation; the single planner still
  decides, and dispatch stays behind the gate/approval/egress policies.
* `server/strategy.go` persists each version and decision with the reason
  naming the evidence class.

## 8. Data flow (one retest, end to end)

```
finding + verification  ──► db.AttackGraphInput ──► attackgraph.Build
        ▲                                              │
        │                                     paths + typed graph
recorded assets/creds                                  │
        │                                      db.UpsertAttackPath
remediation record ⟶ ApplyRemediationVerification      │
        ▲                                              ▼
        │                                      attack_path_events
retest worker ⟶ verification.Run (gated) ⟶ finding_verifications
        │                                              │
        └──── remediation_verifications ◄── remediation.Compare
                                                       │
              refreshAttackPathsForTask ◄──────────────┘
                       │
              strategy.Reassess (context digest)
```

## 9. Non-goals and explicit limits

* No automatic exploitation from a scanner report: a finding only ever becomes a
  path/comparison input, and network traffic is only sent by an explicitly
  scheduled or verified adapter run through the gate.
* No mutation of the target: adapters are read-only or non-invasive; intrusive
  checks require explicit authorization; the fixture adapter is loopback-only.
* Live SIEM: adapters implement the documented REST/export protocols and are
  protocol-tested, but no production tenant was contacted. This is recorded as
  **live integration unverified** everywhere it matters.
* F1 (`server/orchestration.go:316`, spawned child task Target Gate), F2
  (`server/mcp_policy.go:227`, dial-time private-address/DNS-rebinding SSRF) and
  F3 (`evidence/store.go:116`, Windows evidence directory fsync) are
  pre-existing defects outside D.1 scope; they were not modified and are not
  claimed fixed.
