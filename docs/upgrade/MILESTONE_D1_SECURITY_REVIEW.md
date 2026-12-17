# Milestone D.1 — Security Review

Scope: the five D.1 capabilities and every new code path they add. This review
is evidence-based (file references) and lists residual risk honestly.

---

## 1. Authorization and scope preservation

* Every new route is registered on the existing authenticated mux
  (`server/server.go:891-947`) and is therefore subject to the same session/
  bearer authentication as the rest of `/api`. There is no unauthenticated D.1
  endpoint.
* Task-scoped handlers resolve the task through the manager and return 404 for
  unknown tasks; ownership checks for retests are explicit
  (`retestTaskContext`, `server/retest_api.go:51`).
* **Target Gate reuse.** Retest traffic is built with
  `intercept.WithTaskContext(...)` + `intercept.WithTargetScope(...)` per
  execution and sent via `agent.VerificationSender(m.ProxyAddr(),
  m.ProxyCACert())` (`server/retest_worker.go`), which is the same gated path
  agent probes use. There is no second sender and no direct `http.Client` to a
  target in D.1 code. Scope, authorization, egress, redirect validation,
  pinned dialer and redaction therefore apply unchanged.
* The verification engine's own sender is also gated; the fixture runner's
  `LoopbackSender` refuses any non-loopback address
  (`verification/fixture_test.go:TestLoopbackSenderRefusesNonLoopback`).
* **No implicit execution.** A scanner finding, an ingested graph entity, or a
  strategy recommendation never dispatches a tool. Strategy recommendations
  contain no operation; the single planner remains the only dispatcher, behind
  approval and the gate (`strategy/context.go` header contract).

## 2. Adapter safety contract

* Each adapter declares a `Method`: `passive` (no traffic), `non_invasive`
  (cannot modify), `intrusive` (`RequiresAuthorization: true`), or
  `isolated_proof` (`RequiresFixture: true`).
  `TestAdapterCatalogueEncodesSafetyGates` asserts an intrusive adapter is
  always authorization-gated and an isolated-proof adapter always fixture-only.
* Intrusive probes are error-differential, timing, and OOB interaction token.
  None writes target state, persists, exfiltrates data, harvests credentials,
  escalates privileges, evades detection, or moves laterally. The OOB token is
  a random marker, not a data channel.
* Refusal/failure is never a verdict: `OutcomeOf` maps engine states downward
  only; `failed`/`blocked`/`requires_approval` can never become `confirmed`.
* The class-selection endpoint defaults to excluding intrusive adapters
  (`allow_intrusive` must be explicitly `true`), and the catalogue prefers the
  least intrusive sufficient check (`TestAdapterForClassPrefersTheLeastIntrusiveCheck`).

## 3. Secrets

| Secret | At rest | In transit | Exposure |
| --- | --- | --- | --- |
| Retest plan (may hold target credentials in the baseline request) | Sealed with the existing AES-256-GCM envelope (`sealLLMBody`, `db/retests.go:144`) | Only to the target through the gated sender | API views are redacted (`plan_redacted: true`, URL only); plan JSON is never returned |
| Detection connector credentials | Sealed under AAD `detection_connectors.credentials`; write-only endpoint; never selected by list/get | `Authorization`/API-key header to the operator-configured product | `fields_updated` + `has_credentials` only; never echoed or logged |
| LLM/JWT/cookie | Unchanged | Unchanged | Unchanged |

* Credential writes accept an empty string to clear a field; unknown fields are
  rejected (`DisallowUnknownFields`).
* The E2E demo asserts that neither the retest token nor the SIEM token appears
  in create responses, health output, query audit, exports, timelines or the
  combined report.

## 4. Detection connectors (new outbound surface)

* Connectors are operator-configured (admin-authenticated) endpoints; the
  query window is capped at 24 h and ≤2000 rows, with page and request caps
  and per-request timeouts. Queries are read-only by construction.
* `allow_insecure_http` defaults to false; unsafe settings (non-http(s)
  scheme, missing host, zero timeouts, negative page size, sub-second minimum
  interval) are refused by `NewQuerier`
  (`TestNewQuerierRefusesUnsafeSettings`).
* Pagination follows only same-origin `nextLink` URLs
  (`TestDefenderRefusesForeignNextLink`), preventing a compromised response
  from redirecting the connector to an arbitrary host.
* Retries are bounded and only for transient server errors
  (`TestElasticRetriesTransientServerErrors`).
* A disabled or uncredentialed connector makes **no request**; it is reported
  unavailable, never healthy.
* Each query writes an audit row (`detection_queries`) including blocked and
  failed attempts.
* Residual risk: like any SIEM integration, the connector can reach the
  configured endpoint from the ARTEX host. This is intended and
  admin-controlled; there is no per-request user-supplied URL. Operators should
  restrict the credential to read-only scopes (documented requirement of least
  privilege) and prefer HTTPS.

## 5. Data integrity and audit

* Every D.1 write is either versioned (`strategy_versions`, `intel_snapshots`),
  append-only (`graph_events`, `attack_path_events`, `remediation_events`,
  `detection_queries`, `finding_verifications`, `remediation_verifications`),
  or a job row with lease-conditional transitions. No write deletes history.
* Stored attack-path reconciliation updates `state`/`updated_at` only; the row
  and its evidence remain, and a `state_change` event records why.
* `ApplyRemediationVerification` is the only writer of
  `resolved`/`partially_resolved`; a job's own bookkeeping cannot mark a fix.
* Retest job claims use `FOR UPDATE SKIP LOCKED` with a lease; completion is
  conditional on the lease owner, so a cancelled job cannot be overwritten.
* Duplicate active retests are prevented by a partial unique index; the API
  returns the existing job instead of creating a second one.

## 6. Input validation

* Request bodies are size-capped (`MaxBytesReader`) on every new handler.
* Graph ingest validates stable IDs, kinds, sources, confidence and required
  evidence, rejecting invalid rows with 422.
* Retest creation validates schedule kind, interval, expiry and the plan
  contract; recurring cadence below 60 s is refused to avoid hammering a
  target.
* Detection evaluation caps telemetry size and event count.
* Detection query windows must end after they start and are capped at 24 h.
* Connector capability lists are filtered to what the kind can supply.

## 7. Known pre-existing defects (NOT fixed, out of scope)

These were identified before D.1 and remain untouched. D.1 does not claim them:

* **F1** — spawned child task bypasses Target Gate in
  `server/orchestration.go:316`.
* **F2** — MCP transport dial-time private-address / DNS-rebinding SSRF in
  `server/mcp_policy.go:227`.
* **F3** — Windows evidence-directory fsync in `evidence/store.go:116`.

D.1 code does not add or widen the exposure of any of these.

## 8. Residual risk summary

| Risk | Level | Mitigation |
| --- | --- | --- |
| Intrusive probe misuse | Medium (operator-initiated) | Explicit authorization + fixture/approval gating; no destructive primitives |
| SIEM credential scope | Medium | Sealed at rest, write-only, least-privilege guidance; live tenant unverified |
| Retest plan holds target credentials | Medium | Sealed at rest, redacted views, only sent through the gated sender to the in-scope target |
| Connector endpoint reachability | Low | Admin-only configuration; HTTPS by default; same-origin pagination |
| F1/F2/F3 inherited | Unchanged | Documented; not in D.1 scope |
