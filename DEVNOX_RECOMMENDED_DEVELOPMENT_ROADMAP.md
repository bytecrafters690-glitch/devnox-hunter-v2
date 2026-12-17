# DEVNOX HUNTER — Recommended Development Roadmap

**Audit date:** 2026-11-30  
**Basis:** source, tests, runtime evidence and findings in the nine companion audit reports.  
**Goal:** turn the substantial existing implementation into a reproducible, safely isolatable and demonstrably end-to-end autonomous security platform.

## 1. Roadmap principles

1. **Fix trust boundaries before adding autonomy.** More agents and tools amplify the impact of weak authorization, egress and isolation.
2. **Prove one complete workflow before broad feature expansion.** A single authorized campaign must work through strategy, execution, evidence, verification, remediation, retest and reporting.
3. **Default safe, override explicitly.** Permissive target behavior must be an administrator-owned, audited exception—not the global default.
4. **Domain adapters over generic prompting.** Cloud, Kubernetes and AD need typed discovery, normalization, policy checks and tests; an LLM plus missing binaries is not an implemented domain module.
5. **Durable state for consequential decisions.** Approvals, strategy versions, campaign checkpoints and authorization events must survive restart.
6. **Every release must be reproducible.** Reviewed commit, clean build, image digest, SBOM, tests and deployment record must agree.
7. **Do not equate catalog presence with capability.** A feature is complete only when UI → API → authorization → persistence → execution → evidence → result works.

## 2. Current baseline

Strong foundations already exist:

- Go backend, embedded Next.js frontend and PostgreSQL persistence.
- Eight-agent orchestration, task graph, exploration, coverage and tool chaining.
- 71 built-in tools, 260 skills and 14 advanced modules.
- Real advanced-tool runner, bounded output, cancellation, redaction and run history.
- Authentication, ownership middleware, CORS/CSRF, request limits and secret sealing.
- Large NVD/CPE/EPSS/KEV/Exploit-DB datasets.
- Strategy, campaign, attack-path, remediation, retest and detection frameworks.

The immediate work is therefore **hardening, integration and proof**, not rewriting the platform.

## 3. Phase overview

| Phase | Priority | Outcome | Size |
|---|---|---|---|
| P0 | Release blocker | Trust boundaries and reproducible deployment fixed | Large |
| P1 | Highest product value | One durable autonomous campaign works end to end | Large |
| P2 | Highest feature value | Cloud, Kubernetes, AD, segmentation and EDR become operational | XL |
| P3 | Controlled expansion | Phishing and insider-threat modules with consent/privacy safeguards | XL |
| P4 | Production operations | Identity, sandboxing, RLS, resilience, observability and UI quality | XL |

P0 and P1 should precede public multi-user release. P2 modules can be developed in parallel after shared domain-adapter interfaces are defined.

## 4. P0 — Trust boundaries and reproducible release

### P0.1 — Complete server-side authorization

**Problem:** global management routes for agents, tools, custom tools, MCP, skills, LLM profiles, companies and advanced tools lack consistent `adminOnly` enforcement.

**Work:**

- Build a route inventory with columns: method, path, handler, intended role, resource owner, current middleware, test.
- Apply administrator authorization to global management operations.
- Keep member-owned LLM profiles and other legitimate member resources behind explicit ownership checks.
- Add read/write separation for sensitive global configuration.
- Return consistent 403 responses without leaking resource existence.

**Acceptance criteria:**

- Every mutating global management route rejects a valid member token.
- Every member-owned resource route accepts its owner and rejects another member.
- Administrator positive paths still work.
- Automated tests cover all route families, including future registrations.

**Evidence source:** `server/server.go:927-1288`, `server/identity.go:40-155`.

### P0.2 — Fail-closed target and egress defaults

**Problem:** target/goal guards are disabled while autonomous execution and intrusive verification are enabled; raw sockets can bypass proxy-only controls.

**Work:**

- Enable explicit task scope approval by default.
- Require an administrator-owned, expiring, audited override for permissive mode.
- Validate declared targets before dispatch and retain normalized evidence.
- Enforce network policy at container/namespace level; do not rely only on proxy variables.
- Block direct access to metadata, loopback database/API and unrelated internal services from task executors.
- Add durable egress-denial audit events.

**Acceptance criteria:**

- A task with no approved scope cannot produce target traffic.
- A raw socket/scanner cannot bypass the configured network allowlist.
- DNS rebinding and redirect-to-private tests fail closed.
- Override use is visible, attributable and expires automatically.

### P0.3 — Restore TLS and capture integrity

**Work:**

- Remove global `SslInsecure: true`; validate upstream certificates.
- Support an explicit trusted CA bundle for authorized lab targets.
- Make interception fail-open an explicit mode with durable warnings.
- Mark incomplete capture clearly in findings/reports.

**Acceptance criteria:**

- Invalid upstream certificates are rejected by default.
- Certificate-pinned lab targets work through configured CA trust.
- Capture completeness is represented in evidence metadata.

### P0.4 — Dependency and supply-chain gate

**Work:**

- Remediate critical/high frontend dependencies and lockfile drift.
- Audit backend Go dependencies and runtime image packages.
- Add SBOM generation, vulnerability policy and image digest recording.
- Add image signing/provenance when the release pipeline is available.

**Acceptance criteria:**

- No unresolved critical/high finding accepted without documented exception and expiry.
- CI blocks vulnerable dependency updates.
- Deployed image digest maps to a reviewed commit and SBOM.

### P0.5 — Reproducible runtime build

**Work:**

- Start from a clean reviewed checkout.
- Complete the Docker source build without interrupting it.
- Run backend/frontend/runtime smoke tests against that exact image.
- Record Go, Node, image and dependency versions.
- Deploy without changing the old `artex-*` stack.

**Acceptance criteria:**

- Clean build is repeatable.
- Runtime health, migrations, login, one authorized task and tool execution pass.
- Image digest and source commit are recorded in the release report.

## 5. P1 — Durable autonomous campaign

### P1.1 — Persist campaign and approval state

**Work:**

- Persist pending approvals, operator hints, decisions and expiry.
- Store campaign checkpoints and idempotency keys.
- Define restart semantics: resume, pause-for-review or cancel.
- Bind approval to task, actor, tool, operation, normalized input and policy version.

**Acceptance criteria:**

- Restart does not silently lose or replay an approval.
- Replayed requests cannot double-execute a gated operation.
- Approval history is exportable and attributable.

### P1.2 — Golden-path campaign

Create one authorized, low-risk lab engagement that exercises:

1. Scope declaration and target pinning.
2. Goal decomposition and planner output.
3. Strategy version generation.
4. Main/worker coordination.
5. Tool selection and chaining.
6. Coverage-ledger updates.
7. Finding creation and traffic binding.
8. Verification with explicit evidence state.
9. False-positive/rejection handling.
10. Remediation recommendation.
11. Retest scheduling and result.
12. Final report and audit export.

**Acceptance criteria:**

- Every step has persisted records and timestamps.
- A reviewer can reconstruct why each tool ran.
- Failure injection at each step produces a visible, recoverable state.
- No unscoped traffic occurs.

### P1.3 — Verification quality

**Work:**

- Make verification outcome mandatory before “verified” status.
- Separate `not_tested`, `rejected`, `verified` and `false_positive` in UI and reports.
- Require evidence references for accepted verification.
- Add repeatability checks and fixture/live-environment labels.

**Acceptance criteria:**

- No verified finding lacks evidence and method metadata.
- Rejected verifications explain the reason.
- Retest compares against the original evidence baseline.

### P1.4 — Remediation and continuous validation

**Work:**

- Connect remediation transitions to retest jobs.
- Persist expected fix, validation method, owner and due date.
- Add scheduled revalidation and regression detection.
- Feed results back into coverage and lessons.

**Acceptance criteria:**

- A remediation can move from proposed to verified closed with evidence.
- Failed retest reopens the issue and updates strategy.
- Scheduled jobs survive restart and do not duplicate work.

### P1.5 — Budgets and pacing

**Work:**

- Establish safe global defaults for timeout, concurrency, retries and rate limiting.
- Separate token budget, tool-call budget, wall-clock budget and target request budget.
- Make exhaustion visible and recoverable.
- Prevent one task/user from consuming all provider or target capacity.

**Acceptance criteria:**

- Limit tests prove hard stops and clean cancellation.
- Queued work resumes predictably.
- Provider quota errors do not corrupt task state.

## 6. P2 — Operational security-domain modules

### P2.1 — Shared domain-adapter architecture

Define a common adapter contract:

- Discover assets/identities/configuration.
- Normalize findings with source evidence.
- Evaluate policy/control expectations.
- Produce remediation guidance.
- Support dry-run, read-only and authorized-active modes.
- Emit audit events and typed errors.

This prevents five separate brittle prompt-only implementations.

### P2.2 — AWS

**Work:** add `aws` CLI or SDK-based adapter; IAM, S3, EC2, Lambda, CloudTrail and network exposure checks; role assumption; credential isolation; read-only default.

**Acceptance:** fixture account tests plus one authorized sandbox account produce reproducible evidence without exposing credentials.

### P2.3 — Azure / Entra

**Work:** add `az`/SDK adapter; tenant/app/service-principal inventory; conditional access, RBAC, storage and network controls; Graph permissions with least privilege.

**Acceptance:** read-only discovery and policy evaluation work against a test tenant; secrets never enter logs.

### P2.4 — GCP

**Work:** add `gcloud`/SDK adapter; project/IAM/service-account/storage/compute/network checks; organization-policy context.

**Acceptance:** test project discovery and findings are normalized and auditable.

### P2.5 — Kubernetes

**Work:** add `kubectl` or client-go adapter; namespace/workload/RBAC/network-policy/secret-exposure checks; explicit cluster context and read-only default.

**Acceptance:** local kind/minikube fixtures and one authorized test cluster pass; no cross-context confusion.

### P2.6 — Active Directory / Entra identity paths

**Work:** add `bloodhound-python`, Impacket utilities or equivalent SDK collectors; identity/privilege graph normalization; safe collection modes; evidence provenance.

**Acceptance:** lab AD fixtures produce validated identity paths; live collection requires explicit authorization and does not run destructive actions by default.

### P2.7 — Network segmentation

**Work:** build reachability matrix from approved source/target/protocol/port tuples; compare expected and observed paths; distinguish passive inference from active proof.

**Acceptance:** every segmentation conclusion states method, source evidence and uncertainty.

### P2.8 — EDR/XDR validation

**Work:** connect one real tenant first—preferably Splunk or Elastic—then Sentinel and Defender; persist connector health, query provenance, run state and coverage.

**Acceptance:** a controlled synthetic event is generated, queried and correlated end to end with no secret leakage.

### P2.9 — Web/API strengthening

**Work:** complete HTTP sequence workflows, authentication/authorization matrix, schema discovery and replay safety; retain request/response limits and target admission.

**Acceptance:** one authorized API engagement produces stateful evidence and verified authz findings.

## 7. P3 — Phishing and insider-threat modules

These capabilities need explicit legal, consent and privacy design before implementation.

### P3.1 — Phishing testing

**Work:**

- Engagement consent and recipient allowlist.
- Approved templates and sending-domain controls.
- Campaign scheduling and suppression lists.
- Training vs simulation separation.
- Minimal tracking and data retention.
- Immediate stop/cancel controls.
- Evidence and reporting without unnecessary personal data.

**Acceptance:** no recipient can be contacted outside an approved campaign; stop controls work; audit records explain every send.

### P3.2 — Insider threat

**Work:**

- Define authorized data sources and purpose limitation.
- Establish behavior baselines with privacy review.
- Produce explainable risk indicators, not opaque accusations.
- Add case management, human review and appeal/correction workflow.
- Enforce strict role-based access and retention.

**Acceptance:** every alert has explainable evidence and human disposition; sensitive identity data is minimized.

## 8. P4 — Production platform hardening

### P4.1 — Identity

- MFA for administrators and optional/required MFA for members.
- OIDC/SAML enterprise login.
- Verified email ownership.
- Session management UI and revocation.
- Per-account plus per-IP login risk controls.

### P4.2 — Database isolation

- PostgreSQL RLS for tenant-owned tables.
- Separate migration, runtime and read-only roles.
- Request-scoped identity propagation.
- Cross-tenant negative tests for every repository method.

### P4.3 — Agent sandboxing

- Run server unprivileged where possible.
- Per-task containers or microVM/namespace isolation.
- Read-only root filesystem and narrow writable mounts.
- Seccomp/AppArmor or equivalent policy.
- CPU/memory/PID limits and storage quotas.
- Descriptor-relative no-follow file operations to remove root path races.

### P4.4 — Secrets and privacy

- KMS/HSM integration and key rotation.
- Encrypted volumes/backups.
- Retention/purge policy for traffic, LLM bodies, evidence and archives.
- Secret scanning for imports and logs.

### P4.5 — Resilience

- Backup automation with encrypted off-host copies.
- Restore drills with measured RPO/RTO.
- Migration rollback/forward-fix runbooks.
- Queue/checkpoint recovery and idempotency.
- Provider failover and quota-aware scheduling.

### P4.6 — Observability

- Structured logs with correlation IDs.
- Metrics for queue depth, task state, tool latency/failure, provider quota, capture gaps and authorization denials.
- Durable security audit export.
- Alerting for gate bypass attempts, fail-open capture and isolation failure.

### P4.7 — UI/API quality

- Replace silent catches with explicit error states.
- Add SSE reconnection/status indicators.
- Complete loading, empty, partial and stale-data states.
- Generate/version an OpenAPI contract.
- Fix Biome and i18n failures.
- Add role-aware E2E tests for administrator and member journeys.

## 9. Testing roadmap

| Stage | Required coverage |
|---|---|
| Unit | Authorization matrix, guards, sealing, SSRF, path confinement, normalization |
| Integration | PostgreSQL tenant isolation, migrations, campaign state, tool lifecycle |
| Contract | Every frontend `api.*` method against route schema |
| Browser | Admin/member golden paths, forms, errors, empty states, permissions |
| E2E | Authorized campaign through remediation/retest/report |
| Adversarial security | Cross-tenant IDs, CSRF, CORS, rebinding, path traversal, archive bombs, secret leakage |
| Race | Concurrent approvals, task transitions, traffic deletion, secret rotation |
| Resilience | Restart, provider outage/quota, DB outage, disk full, tool timeout |
| Performance | Load/soak, concurrency limits, large traffic queries |
| Recovery | Backup restore and migration rollback |
| Supply chain | Dependency audit, SBOM, image scan, provenance |

## 10. Milestones and exit criteria

### M0 — Trustworthy lab release

- P0 authorization fixed.
- Target/egress defaults fail closed.
- TLS verification restored.
- Critical/high dependencies resolved.
- Clean image build and digest recorded.

### M1 — Autonomous proof release

- Durable approvals/checkpoints.
- Golden-path campaign completed.
- Verification/remediation/retest evidence connected.
- Budgets and failure recovery demonstrated.

### M2 — Domain coverage release

- At least AWS, Kubernetes and one SIEM connector operational.
- AD and Azure/GCP adapters pass lab fixtures.
- Segmentation conclusions include method and evidence.

### M3 — Production multi-user release

- MFA/SSO, RLS, sandboxing, resource limits.
- Backup/restore and rollback drills.
- Full browser/race/load/security suites.
- UI quality gates pass.

### M4 — Controlled advanced capabilities

- Phishing and insider-threat modules only after governance approval.
- Least-privilege tool/skill bundles.
- Continuous validation operating with real records.

## 11. Recommended team sequencing

**First:** backend security, runtime/container and QA/release owners jointly close P0.  
**Then:** autonomous-engine owner plus QA complete the golden-path campaign.  
**In parallel after adapter contract:** cloud, Kubernetes, identity/AD and SIEM owners implement P2 modules.  
**Separately:** platform owner implements identity/RLS/sandbox/backup work.  
**Later:** product, privacy/legal and security teams design phishing/insider modules before coding.

## 12. Definition of done for any feature

A feature is done only when:

1. Its status in the inventory can be upgraded with evidence.
2. UI → API → authorization → database → execution → result is traced.
3. Positive and negative permission tests pass.
4. Failure, empty, loading and cancellation states are usable.
5. Audit records identify actor, task, target, tool and outcome.
6. Secrets are sealed/redacted and never printed unnecessarily.
7. Restart/replay behavior is defined and tested.
8. Runtime dependencies exist in the deployed image.
9. Tests pass in a clean build from the reviewed commit.
10. Documentation matches actual defaults and limitations.

## 13. Final recommendation

Do not start with more tools, more agents or more security domains. First make the existing platform **authorizable, reproducible, durable and demonstrably end-to-end**. Once M1 is proven, domain adapters can be added rapidly without multiplying unverified behavior.
