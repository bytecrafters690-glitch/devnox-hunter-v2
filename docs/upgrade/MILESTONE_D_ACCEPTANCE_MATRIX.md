# Milestone D — Acceptance Matrix

Date: 2026-11-22
Legend: **MET** = implemented and covered by executed tests; **PARTIAL** =
implemented but with a documented limit or without the specified integration;
**NOT IMPLEMENTED** = absent; **N/A** = not applicable to this milestone.

Test evidence names refer to executed Go tests unless stated otherwise. The full
command log is in `MILESTONE_D_TEST_REPORT.md`.

## A. Continuous loop

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| A1 | Understand → Discover → Correlate → Reason → Strategize → Validate → Verify → Report → Reassess without a second pipeline | MET | D5 reuses `strategy.Refine`/`ExplainDecision`; no new planner or runner; server tests exercise the full sequence |
| A2 | Loop is deterministic where it must be | MET | `TestDeterministicBuild`, `TestContextDigestIsStableAndDecisionSensitive`, `TestPlanIsDeterministic` |

## B. D1 — Target intelligence

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| B1 | Every item carries source, detection method, timestamp, confidence, verification, asset/evidence, last observed | MET | `strategy/understanding.go` `IntelItem`; shown in UI items table |
| B2 | Classes: confirmed, strong/weak inference, contradicted, unknown | MET | `IntelClass`; refresh payload `counts` |
| B3 | Evolution impact computed deterministically | MET | `CompareUnderstanding` + `RelevantChanges`; API test asserts second refresh `created=false`, same digest, `strategy_warranted=false` |
| B4 | Irrelevant observation must not create a new strategy version | MET | Unique `(task_id, digest)`; `TestMilestoneDIntelligenceAndAttackPathAPI`; `TestNewEvidenceChangesStrategy` (version only on relevant change) |

## C. D1 — Evidence-backed attack graph

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| C1 | Graph models identities, roles, permissions, misconfigurations, controls, observations | PARTIAL | Assets, hosts, services, endpoints, credentials and findings are modeled; roles/permissions and control nodes are represented only through credential/asset metadata and findings — there is no dedicated IAM/control schema in this milestone |
| C2 | Explicit path statuses (hypothesized, partially validated, validated, rejected, blocked, unknown) | MET | `attackgraph/validate.go`; DB CHECK; API responses |
| C3 | Explainable weighted scoring | MET | `score_breakdown` with `name/effect/why`; rendered in UI |
| C4 | Never validate a path merely because vulnerabilities exist | MET | `TestUnverifiedFindingIsHypothesisNotCompromise`, `TestReachabilityWithoutFindingsIsNotCompromise`, `TestNoEdgeFromSpeculation` |
| C5 | Rejected/blocked evidence excluded | MET | `TestExcludedFindingsNeverCreateEdges`; assessments expose rejected/blocked findings separately |
| C6 | State persisted with first/last seen and change history | MET | `attack_paths`, `attack_path_events`; refresh test asserts events |

## D. D2 — Exploit verification

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| D1 | Passive, non-invasive and isolated adapters | PARTIAL | Catalogue includes 3 passive, 5 non-invasive, 1 intrusive non-invasive, 1 isolated-proof; the isolated-proof adapter is described but no fixture runner is added |
| D2 | Metadata: method, prerequisites, target/auth requirements, risk, timeout, input/evidence schema, confidence, cleanup | MET | `verification/adapters.go`; `TestAdapterCatalogueEncodesSafetyGates`; API test |
| D3 | Explicit outcomes incl. Not Reproduced, Inconclusive, Not Applicable, Blocked, Failed | MET | `OutcomeOf`; `TestOutcomeOfMapsEngineStatesWithoutUpgrading`, `TestOutcomeValidation`; persisted columns |
| D4 | Failed/blocked ≠ absent | MET | `TestIntrusiveWithoutApprovalSendsNothing`, `TestTimeoutIsNotClean`, `TestRefusedIsNotATargetVerdict`; `OutcomeConfidence` gives zero confidence to unrun checks |
| D5 | Safe execution through existing gates | MET | `verificationSender` uses target gate, redirect gate, pinned dialer, egress governor; intrusive requires approval |

## E. D3 — Remediation lifecycle

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| E1 | All 11 lifecycle states | MET | `remediation.LifecycleState`; DB CHECK |
| E2 | Before/after evidence and independently retested | MET | `Snapshot`/`Compare`; verify endpoint compares newest two runs; 422 without two runs |
| E3 | Operator "applied" never auto-resolves | MET | `Transition` cannot yield resolved; API test asserts `requires_verification=true` and state stays `applied` until verify |
| E4 | Failed/inconclusive retest not treated as fixed | MET | `Compare` → `unverifiable`; `VerificationState` → `unable_to_verify` |
| E5 | Lifecycle auditable | MET | `remediation_events` appended per action; API test asserts ≥5 events |
| E6 | Automatic scheduling/background retest | NOT IMPLEMENTED | Verification remains operator-initiated by design; no job was added |

## F. D4 — Detection validation

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| F1 | SIEM/EDR/XDR/IDS/WAF/firewall/endpoint/app-audit/auth-log adapter model | MET (model), PARTIAL (execution) | Ten connector kinds and capability mapping; telemetry is imported, not queried live |
| F2 | MITRE ATT&CK mapping | MET | 8 techniques; `TestCatalogueVocabulary` |
| F3 | Safe scenarios | MET | 5 scenarios, all low risk, authorization-required, one fixture-only; `TestCatalogueVocabulary` |
| F4 | Statuses: Detected / Partially Detected / Not Detected / Telemetry Missing / Integration Unavailable / Inconclusive | MET | `detection.Status`; 10 tests |
| F5 | Missing connector ≠ failed detection | MET | `TestEvaluateUnavailableConnectorIsNotAFailure`, `TestEvaluateMissingCapabilityIsTelemetryMissingNotNotDetected` |
| F6 | Coverage excludes unavailable/missing from rate basis | MET | `TestBuildCoverageExcludesUnavailableFromRateBasis`; API test asserts basis=1, rate=100 |
| F7 | Live connector authentication/querying | NOT IMPLEMENTED | Explicitly out of scope; file/JSON import only |

## G. D5 — Strategy integration

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| G1 | Single planner, no second decision engine | MET | `Refine` only sorts existing selections; `TestRefineReordersWithoutAddingOrRemovingSelections` |
| G2 | Why selected, evidence, alternatives/rejections | MET | `Explanation`; `TestExplainDecisionSeparatesEvidenceRiskAndPrerequisites` |
| G3 | Prerequisites, risk, expected result | MET | Same test; UI card |
| G4 | Change triggers | MET | `Explanation.ChangeTriggers`; rendered |
| G5 | Empty context leaves planning untouched | MET | `TestRefineEmptyContextNeverTouchesThePlan` |
| G6 | Context digest stable/deterministic | MET | `TestContextDigestIsStableAndDecisionSensitive` |

## H. D6 — Delivery

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| H1 | Additive migrations, no data reset | MET | 0016–0020; see migration report |
| H2 | API compatibility | MET | Existing strategy/execution routes unchanged; new fields are additive; no removed field |
| H3 | Agent/tool integration through existing paths | MET | `verify_finding` enhanced; no new tool runner |
| H4 | Dashboard integration | MET | New page + strategy card; `next build` passed |
| H5 | Nine deliverables in `docs/upgrade` | MET | This set |
| H6 | Honest status reporting | MET | This matrix distinguishes MET/PARTIAL/NOT IMPLEMENTED |
| H7 | Browser E2E | NOT PERFORMED | No browser session was run; build/type/i18n checks only |

## I. Preservation and safety constraints

| # | Constraint | Status | Evidence |
| --- | --- | --- | --- |
| I1 | Preserve Go/Next.js/PostgreSQL architecture | MET | No stack change |
| I2 | Preserve records, migrations, checksums | MET | 0001–0015 untouched; only new migrations |
| I3 | Preserve encryption keys/credentials, users, tasks, campaigns, findings, evidence, assets | MET | No destructive migration; no rewrite of existing tables |
| I4 | Preserve Target Gate + authorization | MET | Reused in `verificationSender`; route auth unchanged |
| I5 | Preserve tool registry/runner and agent integration | MET | Existing `verify_finding`/toolset reused |
| I6 | Preserve strategy/execution history | MET | Strategy versions and campaign events untouched; D adds context fields |
| I7 | No fake/mock production behaviour | MET | All endpoints operate on real rows; tests use real PostgreSQL |
| I8 | No persistent access, malware, destructive payloads, exfiltration, credential harvesting, evasion, uncontrolled lateral movement, production data modification | MET | No such code; scenarios are benign markers/canaries in fixtures |
| I9 | Never execute an exploit merely because a scanner reports a vulnerability | MET | Path states require recorded verification; no auto-dispatch |
| I10 | Never auto-create a confirmed finding from an exit code | MET | D writes no finding state; verification remains deterministic |
| I11 | Never disable/bypass real defensive controls | MET | Detection validation reads imported telemetry; no control is altered |
| I12 | Do not modify deferred F1/F2/F3 issues | MET | Not touched |

## J. Mandated validation commands

| Command | Status |
| --- | --- |
| `go build ./...` | MET (clean) |
| `go vet ./...` | MET (clean) |
| `go test ./...` | MET FOR MILESTONE D; NOT GREEN OVERALL — all Milestone D packages pass (`attackgraph`, `verification`, `remediation`, `detection`, `strategy`, `db`), and 4/4 Milestone D server API tests pass. The full server suite has the same 18 pre-existing host-environment failures documented in Milestone C (PowerShell `&&`, Python alias, Windows evidence-store ACLs, POSIX path test, one spawned-gate subtest), plus one host-timing flake in `verification` on a loaded run that passed on rerun. See `MILESTONE_D_TEST_REPORT.md` §3–4. |
| `go test -race` | NOT RUN — race detector requires cgo/gcc, which is not installed on this host |
| `npx tsc --noEmit` | MET |
| `npm run test:i18n` | MET |
| `npx biome check` | MET for changed files (0 errors; repository-wide run has pre-existing warnings) |
| `npx next build` | MET |
| Browser E2E | NOT PERFORMED |
