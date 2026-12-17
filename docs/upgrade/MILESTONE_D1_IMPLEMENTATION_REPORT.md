# Milestone D.1 — Implementation Report

Date: 2026-11-22. Host: Windows 11, Go 1.x toolchain, PostgreSQL 16 local
(`ARTEX_PG_DSN`), Next.js 16.4.6.

This report records what was implemented in Milestone D.1, where it lives, and
the decisions taken. Test evidence is in `MILESTONE_D1_TEST_REPORT.md`; the
reproducible demo is in `MILESTONE_D1_E2E_DEMO_REPORT.md`.

---

## Baseline

Before D.1, Milestone D had: target intelligence snapshots, a heuristic
attack-path assessment (`attack_paths`), a verification engine with probes, a
remediation lifecycle, and rule-based detection evaluation. The D.1 brief asked
for seven things those did not provide: a first-class typed graph, a formal
verification adapter contract with a real fixture runner, a persistent retest
scheduler, real authenticated SIEM connectors with sealed credentials, strategy
integration of that evidence, stored-path reconciliation after a verified fix, a
15-step E2E demo, and this documentation set.

No database was reset, dropped or recreated; all schema work is additive
(migrations 0021–0023; see `MILESTONE_D1_DATABASE_CHANGES.md`). No existing
users, sessions, tasks, findings, assets, evidence or history were deleted.
F1/F2/F3 were not touched.

## Stage 1 — Typed attack graph

Files:
* `attackgraph/attackgraph.go` — `Input`, `Limits`, `DefaultLimits`, `Build`,
  ranking, impact scoring, hypothesis vs compromise rules.
* `attackgraph/entities.go` — entity/relationship vocabularies, stable-ID
  normalization, derivation of entities from assets/findings/credentials, and
  explanations; ingest merge rules.
* `attackgraph/validate.go` — contract validation for entities/edges.
* `attackgraph/entities_test.go`, `attackgraph/attackgraph_test.go` —
  13 derivation/validation tests (hypothesis vs compromise, excluded findings,
  bounded truncation, credential targets, no edge from speculation).
* `db/graph.go`, `db/graph_test.go` — snapshot persistence, events, filters.
* `db/migrations/0021_typed_attack_graph.sql`.
* `server/graph_api.go`, `server/graph_api_test.go` — list/get/entity/events/
  ingest/export handlers; JSON, GraphML and DOT export.
* `web/src/app/(main)/function/attack-graph/page.tsx`,
  `web/src/components/typed-graph-explorer.tsx`,
  `web/src/components/attack-graph-view.tsx`, sidebar entry.

Decisions:
* The derivation emits entities and paths in the same build so the
  visualization and the ranking cannot disagree.
* `Result.Truncated` is authoritative about absence. Reconciliation only runs
  on an untruncated derivation.
* Ingest can create explicit identity/control-plane rows but never overwrites a
  derived row; the source is stored per row.

## Stage 2 — Exploit verification contract and fixture runner

Files:
* `verification/adapters.go` — nine adapters: `passive_headers`,
  `passive_version`, `passive_evidence`, `http_reflection`,
  `http_open_redirect`, `http_differential`, `http_error_differential`,
  `http_timing`, `http_oob`, `fixture_reflection`; `Method` levels
  (`passive`, `non_invasive`, intrusive adapters with
  `RequiresAuthorization`, `isolated_proof`); `Outcome` vocabulary;
  `AdapterForClass` preferring the least intrusive sufficient check.
* `verification/fixture.go` — loopback fixture runner: positive + negative
  control, non-verdict outcomes, cleanup on every path,
  `LoopbackSender` refusing non-loopback targets.
* `verification/adapters_test.go`, `verification/fixture_test.go` —
  catalogue safety gates, incomplete adapter rejection, least-intrusive
  selection, outcome validation, positive/negative fixture runs, cleanup,
  loopback refusal.
* `server/verification_selftest.go(+_test.go)` —
  `GET /api/verification/adapters`, `POST /api/verification/selftest`.

Decisions:
* Adapter metadata is the contract: class, method, risk, prerequisites,
  input/evidence schema, "proves" and "never proves" are stored and served.
* A refused or failed run maps to a non-verdict outcome; `OutcomeOf` cannot
  upgrade an engine state.
* Intrusive adapters cannot run through the API without explicit
  authorization, and the selection endpoint accepts `allow_intrusive=false`.

## Stage 3 — Persistent remediation retesting

Files:
* `remediation/retest.go`, `remediation/retest_test.go` — schedule kinds,
  states, outcomes, plan validation/normalization, `NextRun`, `Backoff`,
  `ShouldReschedule`, `RecordStateForRetest`, `OutcomeFromAfterRun`,
  `OutcomeFromComparison`, `Compare`.
* `db/retests.go`, `db/retests_test.go`, `db/remediation.go` (extensions),
  `db/migrations/0022_remediation_retests.sql` — durable jobs with lease-based
  claiming, dedupe, expiry, max attempts, recurring reschedule.
* `server/retest_api.go` — create/list/get/cancel/reschedule/run with plan
  redaction and dedupe.
* `server/retest_worker.go`, `server/retest_worker_test.go` — 5 s tick, 10 min
  lease, 3 min run timeout; per-execution revalidation; gated verification;
  before/after comparison; attack-path refresh; audit events; retry/backoff;
  recurring reschedule.
* `web/.../tasks/detail/_tabs/retests-tab.tsx` — job list, states, outcomes,
  create/cancel/reschedule controls, schedule indicators.

Decisions:
* `ApplyRemediationVerification` is the only writer of
  `resolved`/`partially_resolved`; only an independent successful verification
  comparison can set them.
* A job created while the record is `applied` transitions it to
  `verification_pending` at execution time, not creation time.
* Claims are lease-conditional; completion is rejected if the caller no longer
  owns the lease, so cancellation/reclaim races are safe.

## Stage 4 — Live detection connectors

Files:
* `detection/connectors.go`, `detection/connectors_test.go` — settings and
  defaults, credential handling, `NewQuerier` for Splunk/Elastic/Sentinel/
  Defender, bounded queries, pagination, retries, normalization,
  `EvaluateQuery`, coverage with an explicit basis.
* `db/detection.go` (extensions) and `db/secrets.go` (AAD-aware sealing),
  `db/migrations/0023_detection_connectors_live.sql`.
* `server/detection_connectors.go`, `server/detection_api.go`,
  `server/detection_connectors_api_test.go` — inventory, sealed write-only
  credentials, health probe, evaluate, bounded query + audit, query history,
  coverage.
* `web/.../validation/page.tsx` (connector status, coverage, live-unverified
  note) and `web/src/lib/api.ts`, `web/src/lib/types.ts` bindings.

Decisions:
* Credentials are sealed AES-256-GCM, never returned or logged; the API
  confirms fields updated without echoing values.
* A disabled connector is "unavailable", never "healthy"; no request is made.
* Missing telemetry never counts as a detection failure: `telemetry_missing`
  and `integration_unavailable` (and `blocked`/`failed`) stay out of the
  detection-rate basis.
* Connector queries are always read-only; the API note states so.

## Stage 5 — Strategy integration, reconciliation and E2E demo

Files:
* `strategy/context.go`, `strategy/context_test.go` — recommendation kinds,
  self-explaining recommendations, `ContextDigest`, `ApplyContext` (never
  touches plan steps), `Reassess`.
* `server/strategy_context.go` — loads intelligence, paths (including rejected,
  explanation-only), verifications, remediations and detection counts;
  `refinePlanWithContext` adds evidence-gap reasons to existing steps without
  changing which steps run.
* `server/strategy.go` — versioning and decisions include context digests and
  evidence-class reasons ("Milestone D.1").
* `db/attack_paths.go` — `AttackPathRejection`, `RejectAbsentAttackPaths`
  (history-preserving, idempotent, `FOR UPDATE`); nil `Findings` fix in
  `UpsertAttackPath`.
* `server/intelligence_api.go` — reconciliation wired into
  `refreshAttackPathsForTask`; HTTP response includes `rejected`.
* `db/milestone_d_test.go` — `TestRejectAbsentAttackPathsRetainsHistoryAndReactivates`.
* `server/strategy_context_integration_test.go` — context recommendations never
  alter plan steps.
* `server/milestone_d1_e2e_test.go` — the 15-step demo
  (`TestMilestoneD1EndToEndDemo`), including a second worker process claiming a
  persisted delayed job after a restart.

Decisions and fixes made while running the demo:
* Plan comparison: v2 may add an evidence-gap **reason** to an existing step
  (that is the integration working); the test now asserts the same steps,
  order and status, plus that the path-evidence reason appears, instead of
  byte equality.
* The restart-proof job is scheduled two hours out so no earlier claim can take
  it, and the test rewinds its persisted `next_run_at` before the second worker
  claims it (a test cannot wait two hours; nothing else about the row changes).
* Target-hit accounting is measured relative to a baseline captured after the
  reachability probes, and the reachability check now performs a real
  `http.Get` in addition to an authenticated router request.

## Contract preservation

* Target Gate, scope validation, admission, egress, redirect validation,
  pinned dialer, redaction and audit are unchanged and are in the path of every
  verification/retest request.
* Existing API routes and frontend components were extended, not replaced;
  new routes are additive.
* Defaults and security policies were not silently changed.
* F1/F2/F3 were not modified.

## Known gaps (honest)

* Live SIEM verification was not performed (no tenant credentials in this
  environment); the adapters are protocol-tested with fixtures only.
* Browser E2E was not performed: standing up a live stack would create
  persistent users/sessions in the shared dev database, which the preservation
  constraints forbid deleting. UI evidence is limited to type checking, i18n,
  lint scope and the production build.
* The repository-wide Biome baseline is not clean (201 pre-existing errors,
  unchanged from Milestone C). Validation found five formatter/import-order
  errors in three D.1 UI files; `biome check --write` fixed them mechanically
  and the D.1 surfaces now report zero errors.
