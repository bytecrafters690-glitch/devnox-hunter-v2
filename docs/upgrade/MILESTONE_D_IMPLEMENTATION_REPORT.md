# Milestone D — Implementation Report

Date: 2026-11-22
Platform: Windows 11 (Git Bash), Go 1.x module `github.com/Autumn-27/artex`,
PostgreSQL 16 (`ARTEX_PG_DSN` used for tests), Next.js `web/` (devnox-hunter-web 2.2.0).

This report is an honest inventory. It distinguishes **implemented**, **partial**
and **not implemented**. It makes no production-readiness claim.

## 1. Summary

Milestone D implements five engines and their serving adapters without replacing
any Milestone A/B/C component:

* D1 evidence-provenanced target intelligence and deterministic snapshot evolution;
* D1 evidence-backed attack paths with explicit states and explainable scoring;
* D2 verification adapter catalogue plus an explicit outcome vocabulary persisted
  with every run;
* D3 an 11-state remediation lifecycle resolved only by recorded before/after
  verification;
* D4 detection-validation vocabulary, safe scenarios, MITRE mapping, deterministic
  evaluation and coverage;
* D5 context-driven reordering and explanation inside the existing strategy engine;
* D6 dashboard integration: a new Continuous Validation page, a "Why this step"
  card on the Strategy Engine page, navigation, types, API client and 109 i18n keys.

## 2. D1 — Target intelligence

Files:

| File | Contents |
| --- | --- |
| `strategy/understanding.go` | `IntelClass`, `IntelItem`, `Understanding`, `BuildUnderstanding`, `CompareUnderstanding`, `RelevantChanges` |
| `strategy/intel.go` | `BuildIntelligence` (property/unknown derivation used by the strategy input) |
| `db/intel_snapshots.go` | `SaveIntelSnapshot`, `LatestIntelSnapshot` (unique on task+digest) |
| `server/intelligence_api.go` | `getTaskIntelligence`, `refreshTaskIntelligence`, `deriveAttackPaths`, attack-path handlers |
| `server/server.go` | Routes for `/api/tasks/{id}/intelligence[...]` |

Behaviour that was explicitly tested:

* re-observing identical evidence does **not** create a snapshot (`created=false`,
  same digest);
* only decision-altering changes set `strategy_warranted=true`;
* read endpoint writes nothing;
* items carry source/method/class/confidence/first/last seen.

Status: **implemented**. Classification inputs come from rows the platform
already recorded plus optional agent signals; no external enrichment was added.

## 3. D1 — Evidence-backed attack paths

Files:

| File | Contents |
| --- | --- |
| `attackgraph/attackgraph.go` | Build graph from assets/hosts/services/endpoints/credentials/findings |
| `attackgraph/paths.go` | Bounded Dijkstra enumeration with alternative suppression |
| `attackgraph/validate.go` | `Assess`, `Signature`, `Summarize`, scoring factors, path states |
| `attackgraph/*_test.go` | 14 unit tests |
| `db/attack_paths.go` | `UpsertAttackPath`, `RecordAttackPathEvent`, `ListAttackPaths`, `ListAttackPathEvents`, `PathIDsBySignature` |

State rules (tested):

* unverified findings produce at most `hypothesized` routes;
* `validated` requires confirmed verification on every weakness edge;
* rejected findings never create edges;
* reachability without findings is not compromise;
* alternatives are bounded and distinct;
* identical input produces identical output (deterministic build).

Status: **implemented**. Persistence stores current state per signature and
appends events only on change. The graph is derived from recorded facts; it does
not probe the target.

## 4. D2 — Exploit verification

Files:

| File | Contents |
| --- | --- |
| `verification/adapters.go` | `Adapter`, `Method` (passive / non_invasive / isolated_proof), `Risk`, 10 adapters, `Outcome`, `OutcomeOf`, `AdapterForClass`, `OutcomeConfidence` |
| `verification/adapters_test.go` | 5 tests: mapping never upgrades, unrun checks carry no confidence, safety gates encoded, least-intrusive selection, outcome validation |
| `verification/verification.go` | Pre-existing probe engine (reflection, error signature, redirect, differential, timing, OOB) reused unchanged |
| `db/migrations/0017_exploit_verification.sql` | Additive columns `adapter`, `method`, `outcome`, `risk`, `confidence` on `finding_verifications` |
| `db/finding_verification_runs.go` | Persists the new metadata |
| `agent/verification_tool.go` | `selectAdapter`, `verify_finding` records adapter/outcome/confidence |
| `agent/tools.go` | `VerifyFindingTool` for dashboard-triggered runs through the same toolset |
| `server/integration_api.go` | `GET /api/verification/adapters` catalogue and `?class=&allow_intrusive=` selection |

Adapter catalogue (IDs): `passive_headers`, `passive_version`,
`passive_evidence`, `http_reflection`, `http_open_redirect`,
`http_differential`, `http_error_differential`, `http_timing`, `http_oob`,
`fixture_reflection`.

Safety behaviour:

* intrusive/medium/high adapters declare `requires_authorization=true`;
  `http_timing` and `http_oob` are `allowed_for_agent=false` unless explicitly
  approved by the engine (`ApproveIntrusive` / `ApproveOOB`);
* metadata describes prerequisites, target requirements, timeout, input/evidence
  schema, cleanup and maximum justifiable confidence;
* `OutcomeOf` maps refusal→`blocked`, failure/timeout→`failed`, and never maps
  those to `not_reproduced`.

Status: **implemented**, with one **partial** element: `fixture_reflection`
describes an isolated-proof adapter but Milestone D adds no fixture runner; the
adapter cannot be executed end-to-end by D itself.

## 5. D3 — Remediation lifecycle

Files:

| File | Contents |
| --- | --- |
| `remediation/lifecycle.go` | 11 states, `Transition`, `Snapshot`, `Compare`, `VerificationState`, `Outcome` |
| `remediation/remediation.go` | Evidence-based `Recommend` (root cause, guidance, config changes, verification procedure, rollback, related paths) |
| `remediation/*_test.go` | 9 tests |
| `db/migrations/0018_remediation_lifecycle.sql` | `remediation_records`, `remediation_verifications` |
| `db/migrations/0020_remediation_events.sql` | `remediation_events` (append-only history) |
| `db/remediation.go` | Ensure/Get/List, conditional `TransitionRemediation`, `ApplyRemediationVerification`, event/verification listing |
| `server/remediation_api.go` | Overview, detail, transition, verify, timeline |
| `server/server.go` | Five routes under `/api/tasks/{id}/...` |

Verified rules:

* `apply` is an operator statement; the response says so and sets
  `requires_verification=true`;
* `Transition` cannot resolve; the only resolution path is
  `VerificationState` after two stored runs;
* insufficient runs → HTTP 422, no state change;
* failed/inconclusive after-check → `unverifiable`, not fixed;
* every action and comparison is appended to the event log;
* conditional updates detect concurrent state changes (HTTP 409).

Status: **implemented**. **Not implemented**: automatic verification scheduling
and background retest orchestration — verification remains operator-initiated
through the normal verification flow.

## 6. D4 — Detection validation

Files:

| File | Contents |
| --- | --- |
| `detection/detection.go` | Status vocabulary, 10 connector kinds, 6 capabilities, 8 MITRE techniques, 5 safe scenarios, `Evaluate`, `BuildCoverage` |
| `detection/detection_test.go` | 10 tests |
| `db/migrations/0019_detection_validation.sql` | `detection_connectors`, `detection_runs` |
| `db/detection.go` | Connector upsert/list/get, run list/record |
| `server/detection_api.go` | Connectors, coverage, evaluate |
| `server/server.go` | Four routes |

Scenarios: `auth-failure-burst` (T1110.001), `benign-scan-probe` (T1595.002),
`canary-file-access` (T1083, fixture-only), `test-connection` (T1046),
`validation-request` (T1190). All declare low risk, a safety statement and
`requires_authorization=true`.

Evaluation order and coverage arithmetic are unit-tested, including
"unavailable connector is not a failure", "capability missing → telemetry_missing",
"unexecuted activity → inconclusive", and exclusion of unavailable/missing runs
from the detection-rate basis.

Status: **implemented** for import-based evaluation. **Not implemented**: live
SIEM/EDR/XDR/IDS/WAF/firewall connectors — by design Milestone D does not query
external systems; `file_import` and operator-supplied JSON are the supported path.

## 7. D5 — Strategy integration

Files:

| File | Contents |
| --- | --- |
| `strategy/context.go` | `Context`, `ContextDigest`, `Refine`, `Explanation`, `ExplainDecision` |
| `strategy/context_test.go` | 7 tests |
| `server/strategy_context.go` | `loadStrategyContext`, `refinePlanWithContext` |
| `server/strategy.go` | Payload exposes `context_digest`, `context_notes`, `explanation`; refreshes use the refined plan |
| `server/execution.go` | Decision log carries `context_digest` and `explanation` |

Guarantees (tested): empty context never touches the plan; refinement never adds
or removes a selection; an explicit unknown promotes its area; a validated
high-risk path demotes continued broad scanning; explanation separates evidence,
risk and prerequisites; the digest is stable across re-observation and changes
when a decision-relevant fact changes.

Status: **implemented**; single planner preserved.

## 8. D6 — Dashboard integration

| Item | Detail |
| --- | --- |
| New page | `web/src/app/(main)/function/validation/page.tsx` — tabs Intelligence / Attack Paths / Verification / Remediation / Detection |
| Navigation | `web/src/navigation/sidebar/sidebar-items.ts` — "Continuous Validation" under Intelligence |
| Strategy page | "Why this step" explanation card + context reordering note |
| Types/API | `web/src/lib/types.ts`, `web/src/lib/api.ts` Milestone D block |
| i18n | 109 new keys in `web/src/i18n/locales/tr.json` |

No dashboard action runs a probe. "Record snapshot", "Recompute and store",
lifecycle transitions, "Evaluate" (import) and "Save connector" are the only
mutations, and each has a visible explanatory note.

Status: **implemented**; verified by `tsc`, `next build` and the i18n checker.
**No browser E2E was performed** (see test report).

## 9. Files touched (Milestone D)

New packages: `attackgraph/`, `detection/`, `remediation/`, `verification/adapters*.go`.

New DB layer: `db/intel_snapshots.go`, `db/attack_paths.go`, `db/detection.go`,
`db/remediation.go`.

New server files: `server/intelligence_api.go`, `server/detection_api.go`,
`server/remediation_api.go`, `server/strategy_context.go`,
`server/milestone_d_api_test.go`.

Modified: `server/server.go` (routes), `server/strategy.go`,
`server/execution.go`, `server/integration_api.go` (catalogue endpoint),
`agent/verification_tool.go` (adapter metadata), `db/finding_verification_runs.go`,
`strategy/context.go` (new), `db/schema.sql` (reference schema).

Migrations added: `0016_attack_path_intelligence.sql`,
`0017_exploit_verification.sql`, `0018_remediation_lifecycle.sql`,
`0019_detection_validation.sql`, `0020_remediation_events.sql`.

## 10. Preservation statement

* No existing project structure was recreated, renamed or replaced.
* No table was dropped or truncated; no database was reset.
* Migrations 0001–0015 are unchanged and remain checksum-stable.
* 0017 only adds columns with defaults, so pre-existing verification rows read
  back unchanged (empty metadata, mapped at read time).
* The execution engine, admission pipeline, target gate, tool registry/runner and
  strategy/execution history are reused, not replaced.
* Deferred F1/F2/F3 issues were not touched.
* No fake/demo behaviour is wired into production paths; all endpoints operate on
  real rows.
