# Milestone D.1 — End-to-End Demo Report

Demo: `TestMilestoneD1EndToEndDemo`
(`server/milestone_d1_e2e_test.go`). It drives the real routed HTTP server,
the real pure engines, the real retest worker and a live PostgreSQL database.
No mocks stand in for the components under test.

Reproduce:

```bash
ARTEX_PG_DSN='postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable' \
  go test ./server/ -run TestMilestoneD1EndToEndDemo -count=1 -v
```

Result (2026-11-22): **PASS** in 2.02 s (final rerun; the first pass in the
same session took 1.94 s).

## Authorization and isolation

* The lab target is an in-process `httptest.Server` on a loopback port. The
  only network traffic in the demo goes to loopback: the retest baseline/test
  pair to the lab fixture, and the Splunk-protocol fixture. Nothing outside
  loopback is contacted, and no production or third-party system is touched.
* The retest plan is stored through the public API; the worker still
  revalidates the task, finding, remediation state and target scope before
  sending anything, exactly as it does in production.
* All fixture rows are removed in `t.Cleanup` in reverse-FK order, then the
  task; the demo is repeatable and leaves no residue.

## The fifteen steps

| # | Step | What the test proves |
| --- | --- | --- |
| 1 | Recorded facts | Inserts a service asset (HTTP :80, stored cookie auth) and an endpoint asset (`/search`, GET, parameter `q`), plus a medium XSS finding on the endpoint; verifies the lab is reachable |
| 2 | Intelligence refresh | `POST /intelligence/refresh` creates the first snapshot (`created: true`) |
| 3 | Initial strategy | `POST /strategy/generate` yields version 1 and **zero** recommendations (no path evidence yet) |
| 4 | Path derivation | `POST /attack-paths/refresh` derives a path whose signature is stable, state is `hypothesized` (a scanner row alone never validates), and `missing_evidence` is non-empty |
| 5 | Strategy v2 | `POST /strategy/refresh` yields version 2 with `version_reason` naming "Milestone D.1", validation ok, the same plan steps/order/status, the new evidence-gap reason present in the plan, and a `rec-path-<signature>` recommendation of kind `verification` carrying `expected_result`, `authorization` and `risk` |
| 6 | Adapter selection | `GET /verification/adapters?class=xss&allow_intrusive=false` selects `http_reflection` |
| 7 | Independent verification | A confirmed verification run (POE 3) is stored; re-derivation moves the path to `validated` |
| 8 | Remediation lifecycle | API actions `recommend → approve → start → apply → schedule_verification` reach `verification_pending` |
| 9 | Durable retest scheduling | `POST .../retests` (immediate, dedupe key `e2e-fix-retest`, plan with a sealed `Authorization` header and marker) returns 201; the view is `plan_redacted` and leaks no secret; a duplicate returns 200 with the same job; a second job is scheduled two hours out as the restart proof |
| 10 | Fresh worker executes the fix | The fix is deployed (`lab.vulnerable=false`); a **newly constructed** `retestWorker` claims and runs the job: completed/`fixed`, record `resolved` with `ResolvedAt`, exactly two verification runs (independent before + fresh after, after outcome `not_reproduced`), the job points at the after run, exactly two HTTP requests hit the target (one baseline, one test), the sealed credential reached the target every time, and exactly one `retest` audit event was appended |
| 11 | Stored path reconciled | The live derivation no longer contains the route; the stored row is `rejected`; a `state_change` history event records why |
| 12 | Strategy v3 | Version 3, context digest changed, and the rejected route no longer produces a verification recommendation |
| 13 | Splunk connector | A Splunk-protocol fixture (health + `search/jobs/export` requiring `Bearer` and the marker) backs a connector created through the API; credentials are written write-only with no echo; the health probe succeeds and returns no token |
| 14 | Detection validation | No connector ⇒ `integration_unavailable`; connector with zero events ⇒ `telemetry_missing`; a bounded query returns two marker events ⇒ `detected`; the query audit is `completed` with 2 events and no token; coverage reports runs 3, detected 1, missing 1, unavailable 1, basis 1, rate 100 |
| 15 | Report and restart persistence | JSON/GraphML/DOT exports download with `attachment` disposition; the JSON export carries the task and the "reachability alone is never a compromise" note; the remediation timeline shows one `fully_fixed` comparison; three detection runs and ≥4 strategy decisions are listed; the combined report contains no secret. Then a **second newly constructed worker** with a different owner claims the persisted delayed job (its due time is rewound because a test cannot wait two hours), executes it, and the job completes `inconclusive` because the record is already resolved — with **zero** additional target requests, the record still `resolved`, and still exactly two verification runs |

## Why these assertions matter

* **No fabricated states.** Path states move only on stored evidence: a
  scanner row is a hypothesis; only an independent verification validates it;
  only a verified remediation removes it.
* **Recommendation is not execution.** Step 5 checks the plan's steps are
  unchanged (only a reason is added). Steps 12/15 show the recommendations
  evolve with evidence without dispatching anything.
* **Restart persistence is real.** Step 9 creates the job through HTTP; step 15
  uses a worker instance that never saw the job in memory, claims it from the
  database, and revalidates. The resolved record makes it inconclusive with no
  traffic — the safety revalidation, not a missing job, is what stops it.
* **Fresh evidence is required.** Step 10 fails if the before run is missing,
  if the after run is reused, or if the comparison is skipped.
* **Detection honesty.** `telemetry_missing` and `integration_unavailable` are
  produced and excluded from the success-rate basis.
* **No secret leakage.** Every response and the final report are scanned for
  the retest token and the SIEM token.

## Fixture details

* Lab handler counts every hit and every request missing
  `Authorization: e2e-retest-secret`; the test asserts the retest traffic
  carried the sealed credential (baseline captured after the reachability
  probes, which are intentionally unauthenticated).
* The Splunk fixture returns two NDJSON rows (`web_alert` with `alert=true`,
  `http_request` with `alert=false`), both carrying the marker and `_time`
  inside the activity window; any request without the token or the marker is
  refused, so a passing query proves both authentication and correlation.
* Temporary environment: the in-memory task created by the shared test
  harness has the Target Gate off at the store layer (as in other tests); the
  production default for new tasks is unchanged.

## Not covered by this demo

* A live SIEM tenant (no credentials available). The adapter protocol is
  exercised; live integration remains **unverified**.
* Browser interaction (see `MILESTONE_D1_TEST_REPORT.md`; browser E2E was not
  performed).
* A real exploit against a real target — by design; D.1 never auto-exploits.
