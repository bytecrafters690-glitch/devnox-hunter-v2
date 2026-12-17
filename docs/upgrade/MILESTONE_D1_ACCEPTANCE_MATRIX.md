# Milestone D.1 — Acceptance Matrix

Status vocabulary: **MET** (implemented and verified by an executed test),
**PARTIAL** (implemented but a stated part is unverified or narrower than the
brief), **NOT IMPLEMENTED**, **NOT TESTED** (code exists, no executed evidence).

Verification basis: `MILESTONE_D1_TEST_REPORT.md` and
`MILESTONE_D1_E2E_DEMO_REPORT.md` (commands and results executed on
2026-11-22).

---

## A. Attack-path graph

| Requirement | Status | Evidence |
| --- | --- | --- |
| First-class typed entities (hosts/assets, services/ports, web apps/endpoints, vulnerabilities/findings, identities/accounts, IAM roles, permissions, groups, trusts, controls, boundaries, auth relationships, cloud resources) | MET | `attackgraph/entities.go`; DB kind CHECK in `0021`; `TestBuildFindsVerifiedAttackPath`, `TestCredentialIsAnImpactTarget` |
| Typed relationships with source, destination, type, provenance, confidence, timestamps, evidence | MET | `graph_relationships` columns; `attackgraph/entities_test.go`; `TestTypedGraphAPI` |
| Stable IDs; first/last observed; verification state; evidence refs; asset association; explanation | MET | UNIQUE `(task_id, stable_id)`; `first_seen/last_seen`; entity `explanation`; `TestTypedGraphAPI` |
| States: hypothesized / inferred / partially validated / validated / rejected / blocked / unknown | MET | DB CHECK + `attackgraph` constants; `TestTypedGraphAPI` |
| A scanner finding never proves a path | MET | `TestUnverifiedFindingIsHypothesisNotCompromise`, `TestReachabilityWithoutFindingsIsNotCompromise`; E2E step 4 |
| Multi-step discovery, ranking, risk, confidence | MET | `Build` ranking; `TestVerifiedFindingRanksByPathImportance` |
| Prerequisites, alternatives, blocked explanations, uncertainty, missing evidence | MET | `path_assessments` carry prerequisites/missing evidence (`server/intelligence_api.go:235-241`); bounded alternatives (`TestAlternativesAreBoundedAndDifferent`); hypothesis notes and blocked-state confidence; E2E step 4 asserts non-empty `missing_evidence` |
| Never invent reachability, credentials or privilege | MET | `TestNoEdgeFromSpeculation`; graph notes; E2E step 11 |
| Dedupe, preserve history, track changes, reject stale/contradictory evidence, recalculate | MET | `ReplaceGraphSnapshot`, `graph_events`; `RejectAbsentAttackPaths`; `TestRejectAbsentAttackPathsRetainsHistoryAndReactivates`; E2E step 11 |
| Avoid strategy churn | MET | `ContextDigest`; E2E steps 12/15 (no path recommendation after rejection) |
| Interactive visualization from backend data with details, evidence, validation status, filtering, blocked-path explanations, history, exportable reports | MET | `typed-graph-explorer.tsx` (state/kind/search filters, detail + evidence + history panel, GraphML/DOT/JSON download; blocked/rejected rendered distinctly); `TestTypedGraphAPI` (export); browser E2E **not executed** for this page (see test report) |

## B. Exploit verification

| Requirement | Status | Evidence |
| --- | --- | --- |
| Consistent adapter contract | MET | `verification/adapters.go`; `TestAdapterCatalogueEncodesSafetyGates`, `TestIncompleteAdapterFailsValidation` |
| Four separated levels | MET | `MethodPassive/NonInvasive/MethodIsolatedProof` + intrusive (authorization-gated); same test |
| Real fixture runner, positive and negative | MET | `verification/fixture.go`; `TestFixtureRunnerPositiveAndNegative`, `TestFixtureRunnerRecordsNonVerdictOutcomes`, `TestFixtureRunnerCleansUpWhateverTheVerdict` |
| Outcomes Confirmed / Not reproduced / Inconclusive / Blocked / Requires approval / Unsupported / Failed | MET | `Outcome` constants + `OutcomeValidation`; `TestOutcomeOfMapsEngineStatesWithoutUpgrading` |
| Failed ≠ confirmed | MET | same test; `TestOutcomeConfidenceNeverRewardsAnUnrunCheck` |
| Per-attempt immutable audit | MET | `finding_verifications` rows + `remediation_events`; E2E step 10 asserts exactly one audit event and two runs |
| Strict prohibitions (no persistence, malware, destructive, exfiltration, credential harvesting, unauthorized privesc, stealth, uncontrolled lateral movement, production exploitation/modification) | MET | Adapter catalogue limited to passive/non-invasive/authorization-gated probes and a loopback fixture (`verification/adapters.go`); no primitive implements those behaviours |
| All traffic via existing Target Gate/scope/auth/egress/runner | MET | `server/retest_worker.go` gated context + `agent.VerificationSender`; `LoopbackSender` refusal test |
| Never auto-exploit from a scanner report | MET | E2E steps 4/7: only an explicit verification run validates; no dispatch from derivation |

## C. Automatic remediation retesting

| Requirement | Status | Evidence |
| --- | --- | --- |
| Persistent scheduler/worker | MET | `server/retest_worker.go`; `remediation_retests`; `retestWorker` built in tests |
| Immediate / scheduled / delayed / recurring / manual | MET | `remediation/retest.go`; `TestRetestVocabulary`, `TestNextRun` |
| Cancel / reschedule | MET | `POST .../cancel`, `.../reschedule`; `TestRetestAPIJobLifecycleAndSecretRedaction`; `TestRetestAPIValidation` |
| Expiry, max retries, backoff, circuit limits | MET | `expires_at`, `max_attempts`, `Backoff`, `ShouldReschedule`; `TestBackoffGrowsAndCaps`, `TestRetryRules`, `TestRetestWorkerFailedAttemptRetriesWithBackoff` |
| Restart survival | MET | job row is the source of truth; E2E step 15 second worker claims persisted job |
| DB-backed durable jobs, dedupe, concurrency protection | MET | `0022` unique active index; `ClaimRetests` `FOR UPDATE SKIP LOCKED` + lease; `CompleteRetest` lease-conditional; E2E step 9 dedupe |
| Readiness → revalidate → eligible → safe adapter → existing pipeline → fresh evidence → before/after → evidence-based status → audit → reschedule | MET | `execute()` flow; `TestRetestWorkerFixedResolvesWithBeforeAndAfter`, `...StillVulnerableReopens`, `...WithoutBeforeIsInconclusive`, `...RefusesUnapprovedIntrusivePlan` |
| Only independent successful verification may establish fixed | MET | `ApplyRemediationVerification` sole writer; E2E step 10 |
| Auth revalidation every execution | MET | E2E step 15 (record resolved ⇒ inconclusive, zero traffic) |
| Dashboard/APIs on real persisted jobs | MET | `retests-tab.tsx` + retest API tests; browser E2E not executed for this tab |

## D. Detection validation

| Requirement | Status | Evidence |
| --- | --- | --- |
| Reusable scenario framework; five scenarios + tests | MET | `detection/detection.go`; `TestScenarioContractIsComplete` |
| Real authenticated connectors: Sentinel, Splunk, Elastic Security, Defender, others | **PARTIAL** | Implemented + protocol-tested: `TestSplunkQueryIsBoundedAndAuthenticated`, `TestElasticPagesAndTruncates`, `TestElasticAuthFailureIsTyped`, `TestSentinelQueryShapeAndRows`, `TestDefenderFollowsOnlySameOriginPages`. **Live integration unverified** (no tenant credentials). |
| Secure secret storage; no plaintext | MET | Sealed AES-256-GCM; `TestDetectionConnectorCredentialsAreSealedAndWriteOnly` |
| Health checks; least privilege | MET | health probe handlers + tests; docs require read-only scope |
| Bounded queries, pagination, rate limits, timeouts/retries | MET | `detection/connectors.go`; Splunk/Elastic/Defender tests; 24 h window cap + 2000-row cap (E2E step 14) |
| Normalized results | MET | `normalise`; connector tests |
| Audit every query | MET | `detection_queries`; E2E step 14 (count 1, no token) |
| Correlation with recorded activity | MET | `Evaluate` + E2E step 14 (`detected`) |
| Statuses incl. missing telemetry ≠ failure | MET | `TestEvaluateQueryKeepsRefusedAndFailedApart`; E2E step 14 (`telemetry_missing`) |
| Coverage / ATT&CK; exclude unavailable/untested from success rates | MET | `TestCoverageCountsBlockedAndFailedOutsideTheBasis`; E2E step 14 basis=1 of 3 runs |
| UI with no fake status | MET | `validation/page.tsx` renders backend runs/coverage and the live-unverified note; browser E2E not executed for this page |

## E. Strategy integration

| Requirement | Status | Evidence |
| --- | --- | --- |
| Identify graph evidence gaps | MET | `strategy/context.go`; E2E step 5 (`rec-path-<sig>`) |
| Recommend discovery / safe verification / retests / detection validation | MET | recommendation kinds; E2E steps 5, 15 (`rec-detection-connector`) |
| Reassess paths on verification changes; recalculate risk on independently verified remediation | MET | re-derivation + reconciliation; E2E steps 7, 11 |
| Single planner + single execution pipeline | MET | `ApplyContext` never touches plan steps; `TestStrategyCarriesContextRecommendationsWithoutTouchingThePlan`; E2E step 5 |
| Agent recommends but cannot bypass gate/approval/policies | MET | recommendations carry no operation; API note + planner tests |
| Explain why / evidence / prerequisites / expected result / risk / authorization / alternatives | MET | `ContextRecommendation` fields; E2E step 5 asserts expected_result/authorization/risk |
| Bounded budgets | MET | recommendation budget fields; context counts capped |

## F. Database / API

| Requirement | Status | Evidence |
| --- | --- | --- |
| Additive migrations only; preserve checksums/history | MET | migrations 0021–0023; `TestMigrationsApplyNewVersionOnceInOrder` |
| Indexes / FKs | MET | see database changes doc |
| Transaction-safe scheduling; prevent duplicate jobs/races | MET | `0022` partial unique index; `ClaimRetests`/`CompleteRetest`; E2E step 9/10 |
| Backward compatibility | MET | no route or table contract removed; existing tests pass |
| Pagination/filtering/validation | MET | `limit`/`offset`/filters on graph/paths/detections/retests; validation tests |
| Auth on every endpoint | MET | all routes on the authenticated mux; existing auth tests pass |
| Auditable changes | MET | append-only events + query audit + versioned strategy |
| No secrets/sensitive evidence exposure | MET | redaction + sealed storage; E2E secret scan |
| Document every endpoint/schema change | MET | `MILESTONE_D1_API_REFERENCE.md`, `MILESTONE_D1_DATABASE_CHANGES.md` |

## G. Frontend

| Requirement | Status | Evidence |
| --- | --- | --- |
| Functional controls wired to real APIs | MET | attack-graph, verification, retests, detection, strategy components call real endpoints (`web/src/lib/api.ts`) |
| Loading / empty / error / permission / approval states | MET | components branch on loading/error/empty; approval returned by API and rendered |
| Status indicators; evidence inspection; history | MET | typed-graph explorer, retests tab, validation page |
| Localization | MET | `node scripts/check-i18n.mjs` — 3437 keys checked, 0 missing |
| No do-nothing buttons / hardcoded success / fake metrics / simulated health / fabricated graph data | MET (code review) | every control calls an API; no client-side graph generation; health from backend |
| Preserve design system / responsive layout | MET (build) | `npm run build` passed; browser E2E **not executed** this round, so visual/regression claims are limited to compilation and type checking |
| Browser end-to-end | **NOT TESTED** | not performed; no live stack was stood up (standing one up would create persistent users/sessions in the shared dev database, which the preservation constraints forbid deleting) |

## H. Testing and deliverables

| Requirement | Status | Evidence |
| --- | --- | --- |
| No completion from compilation/mocks | MET | PG-backed tests + E2E use real server/DB |
| Per-capability tests | MET | see test report inventory (124 pure-engine tests, 18 targeted server tests, 15-step E2E) |
| `go build ./...`, `go vet ./...` | MET | both exit 0 |
| `go test ./...` green | **PARTIAL** | not green: 18 `server` failures, every one in a documented pre-existing category (F1, F3, Windows shell/Python/path) and none in D.1 code; `db` passes in 349 s; the five D.1 engine packages pass (124 tests, 0 failures) |
| Race detector | **NOT TESTED** | host has no C compiler (`-race requires cgo`, no `gcc`); documented as a host limitation, not a result |
| Migration tests on a real DB | MET | `db` suite `ok` 349 s; named `TestOpenMigratesFreshDatabase`, `TestMigrationsApplyNewVersionOnceInOrder`, `TestRejectAbsentAttackPathsRetainsHistoryAndReactivates` PASS |
| `tsc`, i18n, biome, production build | MET for tsc/i18n/build; biome **PARTIAL** (repo-wide pre-existing errors; D.1 files clean) | test report |
| Browser E2E where supported | **NOT TESTED** | see test report |
| Fifteen-step E2E demo | MET | `TestMilestoneD1EndToEndDemo` PASS |
| Eight deliverables | MET | this file plus the other seven `MILESTONE_D1_*` documents |

## Overall verdict

The four D.1 capabilities are implemented and test-verified. Two items remain
honestly open and are **not** claimed as complete:

1. **Live SIEM integration** — adapters are implemented and protocol-tested;
   no production tenant was contacted.
2. **Browser E2E** — not executed this round; frontend evidence is limited to
   type checking, i18n, lint scope and the production build.

Suite qualification: `go test ./...` is **not** green on this host. The 18
`server` failures are the unchanged pre-existing set classified in
`MILESTONE_D1_TEST_REPORT.md` (F1 spawned-task gate, F3 Windows evidence fsync,
Windows PowerShell/Python/path tooling); none is in D.1 code, and the D.1
packages, targeted D.1 server tests and the 15-step E2E all pass. The race
detector could not run because the host has no C compiler.

No F1/F2/F3 claim is made.
