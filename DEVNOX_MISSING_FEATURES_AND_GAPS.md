# DEVNOX HUNTER — Missing Features and Gaps

**Audit date:** 2026-11-30  
**Source root:** `/home/asad/CascadeProjects/DEVNOX-HUNTER`  
**Purpose:** distinguish genuinely missing capabilities from implemented-but-unproven, disabled, partial, backend-only and broken functionality.

## 1. How to read this report

Each gap has exactly one audit status:

- **IMPLEMENTED & VERIFIED** — present and supported by appropriate evidence; may still have a documented limitation.
- **IMPLEMENTED BUT NOT FULLY VERIFIED** — implementation exists, but runtime/external/integration proof is incomplete.
- **PARTIALLY IMPLEMENTED** — meaningful subset exists; important end-to-end parts are absent.
- **UI ONLY** — interface exists without a real backend connection.
- **BACKEND ONLY** — backend capability exists without a complete operational/user-facing path.
- **CONFIGURED BUT NOT FUNCTIONAL** — implementation/configuration exists, but the current deployment has not made it operational or runtime evidence is empty.
- **BROKEN** — an implemented path currently fails a required check or contains a blocking defect.
- **MISSING** — no adequate implementation was found.

A zero-row table does not prove the code is missing. It proves that the capability was not exercised or populated in the audited deployment. Those cases are marked **CONFIGURED BUT NOT FUNCTIONAL**, not MISSING.

## 2. Highest-impact gaps

1. Global administrator authorization is inconsistent across management route families.
2. Target/goal gates default permissive while autonomous execution and intrusive verification default on.
3. Strategy, campaign, attack-path, detection, remediation and notification features have code and UI but zero operational records.
4. Cloud, Kubernetes and AD/Entra workflows lack required runtime binaries.
5. Phishing and insider-threat capabilities are missing.
6. The agent executor is contained but not sandboxed; the root server retains documented filesystem races.
7. Traffic upstream TLS verification is disabled and interception can fail open.
8. Frontend dependencies include critical/high findings.
9. Browser, race, load, backup/restore, migration-rollback and clean image-rebuild verification remain incomplete.
10. Runtime source/image provenance is not reproducible from the dirty checkout.

## 3. Autonomous-engine and workflow gaps

| ID | Capability/gap | Status | Evidence | User-visible consequence |
|---|---|---|---|---|
| GAP-001 | Strategy generation and versioning | CONFIGURED BUT NOT FUNCTIONAL | Code/API/UI exist; zero `strategy_versions` and `strategy_decisions` | No demonstrated strategy loop in this deployment |
| GAP-002 | Controlled execution campaigns | CONFIGURED BUT NOT FUNCTIONAL | `server/execution.go`; zero campaigns, checkpoints and events | No persisted campaign start/pause/resume/approve lifecycle was exercised |
| GAP-003 | Campaign approval durability | PARTIALLY IMPLEMENTED | Approvals/hints are memory-only in `server/execution.go` | Restart loses pending approvals and operator context |
| GAP-004 | Attack-path analytics | CONFIGURED BUT NOT FUNCTIONAL | Analytics code/API/UI; zero attack paths and path events | Dashboard cannot show demonstrated path analysis |
| GAP-005 | Continuous strategy reassessment | CONFIGURED BUT NOT FUNCTIONAL | Strategy/exploration code exists; no strategy records | No evidence of recurring strategy revision from live outcomes |
| GAP-006 | Remediation lifecycle | CONFIGURED BUT NOT FUNCTIONAL | APIs/UI/workers exist; zero remediation records/verifications | Findings are not demonstrated moving through remediation and verified closure |
| GAP-007 | Scheduled remediation retest | PARTIALLY IMPLEMENTED | Retest code and one finding retest row exist | Scheduling exists, but only one record does not prove reliable repeated retesting |
| GAP-008 | Finding verification | PARTIALLY IMPLEMENTED | 44 findings; seven verification rows: four `not_tested`, three `rejected` | Verification is not consistently completed; no accepted live verification in the sampled rows |
| GAP-009 | Detection validation | CONFIGURED BUT NOT FUNCTIONAL | Four adapters and fixture tests; zero connectors/queries/runs | No real Sentinel/Splunk/Elastic/Defender validation |
| GAP-010 | Notification channels and deliveries | CONFIGURED BUT NOT FUNCTIONAL | Backend/UI exist; zero channels and deliveries | No configured alert path |
| GAP-011 | Reflective/self-improvement lessons | CONFIGURED BUT NOT FUNCTIONAL | Lesson extraction/API exists; zero RSI lesson rows | No demonstrated learning loop |
| GAP-012 | HTTP sequence execution | CONFIGURED BUT NOT FUNCTIONAL | API/tool/UI exist; zero sequence rows | No persisted stateful API sequence has been run |
| GAP-013 | Agent coordination | IMPLEMENTED BUT NOT FULLY VERIFIED | Eight agents, 1,092 nodes, 1,691 edges and 289 coverage rows | Coordination data exists; deterministic multi-agent success was not fully validated |
| GAP-014 | Task/campaign budget enforcement | PARTIALLY IMPLEMENTED | Limits/defaults and tests exist; global tool throttle/concurrency/retry defaults are zero | Budget semantics depend on task/campaign settings rather than a safe global default |
| GAP-015 | Autonomous external-provider completion | IMPLEMENTED BUT NOT FULLY VERIFIED | Runtime LLM usage exists; selected NVIDIA requests returned HTTP 429 quota errors | Provider quota can stop end-to-end autonomous verification |
| GAP-016 | Raw LLM recording | CONFIGURED BUT NOT FUNCTIONAL | Admin UI/APIs exist; `llm_records` has zero rows | No raw request/response evidence available for review |

## 4. Security-domain feature gaps

| ID | Domain | Status | What exists | What is missing or unproven |
|---|---|---|---|---|
| GAP-017 | Internal pentesting | PARTIALLY IMPLEMENTED | Host/asset graph, scanning, credential tools, Bash, findings, coverage | No complete demonstrated internal-only engagement workflow with segmentation/lateral-movement proof |
| GAP-018 | Web pentesting | IMPLEMENTED BUT NOT FULLY VERIFIED | Proxy, WebFetch, Nuclei, SQLi/XSS/SSRF/XXE adapters, verification tools, findings | No exhaustive target/browser proof; upstream TLS verification is disabled |
| GAP-019 | API pentesting | PARTIALLY IMPLEMENTED | Traffic inspection/replay/import, HTTP sequence framework, verification adapters | No populated sequences, complete API-schema discovery workflow or demonstrated authz matrix |
| GAP-020 | Cloud security — AWS | BROKEN | Generic Bash, HTTP, CVE/intelligence and asset capabilities | `aws` CLI missing; no demonstrated AWS-specific discovery/IAM/control validation |
| GAP-021 | Cloud security — Azure | BROKEN | Generic Bash/HTTP/agent tooling | `az` CLI missing; no demonstrated Entra/Azure resource validation |
| GAP-022 | Cloud security — GCP | BROKEN | Generic Bash/HTTP/agent tooling | `gcloud` CLI missing; no demonstrated GCP discovery/IAM validation |
| GAP-023 | Kubernetes | BROKEN | Generic network/API tools | `kubectl` missing; no cluster/RBAC/workload/network-policy validation path |
| GAP-024 | Active Directory / Entra | BROKEN | Generic credential-testing and host tools | `bloodhound-python` and `impacket-getNPUsers` missing; no demonstrated AD attack-path collection/validation |
| GAP-025 | Network segmentation | PARTIALLY IMPLEMENTED | Assets, services, graph/exploration and raw network tools | No active rule/route/firewall validation or proven reachability matrix |
| GAP-026 | Phishing testing | MISSING | Generic email notification and reporting only | No campaign, audience, template, tracking, landing-page or consent workflow |
| GAP-027 | Insider threat | MISSING | Generic audit/activity data | No UEBA, identity behavior baseline, insider-risk model or case workflow |
| GAP-028 | EDR/XDR validation | PARTIALLY IMPLEMENTED | Sentinel, Splunk, Elastic and Defender adapters with fixtures | No real tenant connector, query/run or detection-coverage evidence |
| GAP-029 | Attack-path proof | PARTIALLY IMPLEMENTED | Evidence-state graph and analytics APIs | No populated paths and no demonstrated active proof of complete exploit chain |
| GAP-030 | Vulnerability intelligence | IMPLEMENTED & VERIFIED | 433,502 NVD CVEs, 2,163,409 CPE mappings, 414,215 EPSS rows, 1,808 KEV rows, 47,776 Exploit-DB rows | Large datasets prove ingestion, not target-specific match accuracy |
| GAP-031 | Continuous validation | PARTIALLY IMPLEMENTED | Retest/remediation/detection frameworks | No sustained scheduled validation records across these subsystems |

## 5. Tool, skill and integration gaps

| ID | Capability/gap | Status | Evidence | Consequence |
|---|---|---|---|---|
| GAP-032 | Advanced tool dispatch | IMPLEMENTED & VERIFIED | Persisted completed/failed runs across multiple modules | Real backend execution exists, not only catalog UI |
| GAP-033 | Masscan raw-socket execution | PARTIALLY IMPLEMENTED | One completed run; executor lacks `CAP_NET_RAW` by design | May require TCP-connect alternatives or explicit privilege design |
| GAP-034 | Empire operational console | PARTIALLY IMPLEMENTED | Read-only listener/agent metadata operations | No complete interactive Empire operation from DEVNOX |
| GAP-035 | Sliver session operations | PARTIALLY IMPLEMENTED | Server/implant/session metadata paths | Session metadata is not an interactive C2 console |
| GAP-036 | Starkiller standalone CLI | MISSING | Assets and backend web launch exist; no `starkiller` executable | CLI automation absent; web launch may still function |
| GAP-037 | MCP integrations | CONFIGURED BUT NOT FUNCTIONAL | Two configured servers; both disabled | No live external MCP capability in current runtime |
| GAP-038 | Per-agent least-privilege tool/skill bundles | PARTIALLY IMPLEMENTED | Visibility tables and configuration exist | All 71 tools and 260 skills are bound to all eight agents |
| GAP-039 | Cloud/Kubernetes/AD-specific tool adapters | MISSING | Required binaries absent | Generic agent reasoning cannot replace validated domain adapters |
| GAP-040 | Tool health as mission proof | IMPLEMENTED BUT NOT FULLY VERIFIED | Binary/version/help checks and run history | `--help` success does not prove target operation success |
| GAP-041 | Global tool rate/concurrency/retry defaults | MISSING | `config/runtime.go` defaults all three to zero | No default global brake across every execution path |
| GAP-042 | External web-search integration | IMPLEMENTED BUT NOT FULLY VERIFIED | Settings test endpoint/UI exists | Full search-provider reliability was not externally verified |

## 6. API, database and UI gaps

| ID | Capability/gap | Status | Evidence | Consequence |
|---|---|---|---|---|
| GAP-043 | Complete route inventory | IMPLEMENTED & VERIFIED | 377 method/path pairs, 317 unique paths | Inventory complete; not every endpoint was dynamically called |
| GAP-044 | Page/component API trace | IMPLEMENTED & VERIFIED | 42-page trace including child components | Wiring is mapped; successful behavior is not implied |
| GAP-045 | Full browser interaction matrix | IMPLEMENTED BUT NOT FULLY VERIFIED | Four authenticated pages smoke-tested | Most buttons/forms/error states not browser-verified |
| GAP-046 | Consistent UI error/empty states | PARTIALLY IMPLEMENTED | Several pages have loading/empty/error handling; others swallow failures | API failure can appear as empty data, especially command logs and settings |
| GAP-047 | Administrator UI/API parity | PARTIALLY IMPLEMENTED | UI role gates exist on some pages | Several backend management routes lack matching `adminOnly` enforcement |
| GAP-048 | Member data isolation | IMPLEMENTED BUT NOT FULLY VERIFIED | Middleware and scoped queries/tests | Recognized ownership paths are covered; global/shared resources remain sensitive |
| GAP-049 | SSE reconnection/error UX | PARTIALLY IMPLEMENTED | Real EventSource streams exist | Logs/activity UI lacks a complete explicit reconnection/error state |
| GAP-050 | API documentation/spec | PARTIALLY IMPLEMENTED | Central TypeScript client and route registrations | No complete audited OpenAPI contract was established |
| GAP-051 | Database migration rollback | MISSING | 29 forward migrations | No tested down-migration/rollback path |
| GAP-052 | Database row-level security | MISSING | No PostgreSQL RLS policies found | Tenant isolation depends on application code |

## 7. Security and infrastructure gaps

| ID | Capability/gap | Status | Evidence | Consequence |
|---|---|---|---|---|
| GAP-053 | Global management authorization | PARTIALLY IMPLEMENTED | Missing `adminOnly` on agents/tools/MCP/skills/profiles/company/tool routes | Authenticated members may reach administrator operations |
| GAP-054 | Mandatory target gate | CONFIGURED BUT NOT FUNCTIONAL | Target/LLM guard disabled in current settings | Mandatory-control wording does not match effective runtime |
| GAP-055 | Full agent sandbox | MISSING | UID/GID containment only | Compromised agents retain network and some host/container access |
| GAP-056 | Root-path race closure | PARTIALLY IMPLEMENTED | Many paths hardened; residual races documented | Root server may still be redirected by executor-controlled paths |
| GAP-057 | MITM upstream TLS verification | BROKEN | `SslInsecure: true` | On-path target impersonation and evidence integrity risk |
| GAP-058 | Fail-closed interception | PARTIALLY IMPLEMENTED | Explicit fail-open passthrough | Traffic may be unrecorded after interception failure |
| GAP-059 | Browser session hardening | PARTIALLY IMPLEMENTED | JWT in localStorage plus JavaScript cookie | XSS can steal bearer-equivalent session token |
| GAP-060 | MFA/SSO/OIDC | MISSING | Local password/JWT only | No strong second factor or enterprise identity lifecycle |
| GAP-061 | Email ownership verification | MISSING | Email field/reset flow without verified challenge | Registered email is not proven controlled by the user |
| GAP-062 | Per-account login lockout | MISSING | Per-IP throttling exists; code explicitly notes no account lockout | Distributed attempts remain possible |
| GAP-063 | Secret sealing | IMPLEMENTED BUT NOT FULLY VERIFIED | Column sealing and wrong-key tests | No independent crypto/KMS/key-rotation audit |
| GAP-064 | Container CPU/memory/PID limits | MISSING | No Compose/live limits | Resource exhaustion can affect host/container |
| GAP-065 | Read-only container root | MISSING | Writable root filesystem | Persistence and accidental modification surface remains |
| GAP-066 | Traffic/evidence retention policy | MISSING | Persistent plaintext traffic/evidence paths | Sensitive data has no verified lifecycle/purge policy |
| GAP-067 | Backup/restore assurance | MISSING | No restore drill | Recovery capability and RPO/RTO are unknown |
| GAP-068 | Dependency security gate | BROKEN | One critical, 12 high, eight moderate npm findings | Release-quality/security gate fails |
| GAP-069 | SBOM/image signing/provenance | MISSING | Local image only | Deployed artifact cannot be independently attested |
| GAP-070 | Source-to-runtime reproducibility | IMPLEMENTED BUT NOT FULLY VERIFIED | Dirty source; rebuild interrupted | Exact running binary cannot be tied to reviewed source |
| GAP-071 | Container network isolation | PARTIALLY IMPLEMENTED | Loopback-published ports; normal bridge network | No per-task namespace/egress policy |
| GAP-072 | Audit completeness across bypasses | IMPLEMENTED BUT NOT FULLY VERIFIED | Multiple persisted audit paths | Not every shell/raw-socket/fail-open path is proven audited |

## 8. Testing and quality gaps

| ID | Capability/gap | Status | Evidence | Consequence |
|---|---|---|---|---|
| GAP-073 | Backend build/vet | IMPLEMENTED & VERIFIED | Explicit-package build and vet passed | Host/source compile evidence exists |
| GAP-074 | Backend unit/integration tests | IMPLEMENTED & VERIFIED | 31 explicit packages passed or had no tests | `data/` permissions prevented the normal `./...` invocation |
| GAP-075 | Full race suite | IMPLEMENTED BUT NOT FULLY VERIFIED | Partial race output only | Concurrency assurance incomplete |
| GAP-076 | Frontend TypeScript/build | IMPLEMENTED & VERIFIED | Typecheck and static build passed | Frontend compiles |
| GAP-077 | Frontend functional tests | IMPLEMENTED & VERIFIED | 18 tests passed | Core helper behavior covered |
| GAP-078 | Biome quality gate | BROKEN | 216 errors, 254 warnings, 905 infos | Lint/format gate fails |
| GAP-079 | i18n completeness | BROKEN | 207 missing `tr.json` entries | Translation gate fails |
| GAP-080 | Full browser E2E | IMPLEMENTED BUT NOT FULLY VERIFIED | Four pages smoke-tested | Complete user journeys not proven |
| GAP-081 | Load/soak/chaos | MISSING | Not performed | Capacity and failure recovery unknown |
| GAP-082 | Migration rollback/restore | MISSING | Not performed | Upgrade failure recovery unknown |
| GAP-083 | Clean Docker source rebuild | IMPLEMENTED BUT NOT FULLY VERIFIED | Corrected build was interrupted | Running image provenance not proven |
| GAP-084 | External LLM E2E | IMPLEMENTED BUT NOT FULLY VERIFIED | HTTP 429 quota on selected requests | Provider-dependent flow not completed |
| GAP-085 | Real cloud/SIEM/MCP integration | CONFIGURED BUT NOT FUNCTIONAL | No credentials/connectors/runs used in audit | External integrations remain unverified |

## 9. What is not missing

To avoid a misleading “everything is absent” conclusion:

- The repository contains a substantial real backend, frontend and database implementation.
- 377 API method/path pairs and 42 pages are present and statically traced.
- 97 PostgreSQL tables and 29 migrations exist.
- Eight agents, 71 built-in tools, 260 filesystem skills and 14 advanced modules are registered.
- Advanced-tool execution and persisted run history are real.
- Authentication, ownership middleware, CORS/CSRF, request limits, sealed secrets and SSRF-aware clients are real controls.
- NVD/CPE/EPSS/KEV/Exploit-DB datasets are populated at large scale.
- Findings, traffic bindings, exploration nodes/edges and coverage records are populated.
- Backend compile/vet/tests and frontend typecheck/build/functional tests passed.

The central problem is not lack of code. It is **uneven end-to-end operational proof, inconsistent security defaults/authorization, missing domain adapters/binaries, and incomplete production hardening**.

## 10. Gap closure order

1. Close authorization, target-gate, TLS and dependency defects.
2. Establish reproducible build/runtime provenance.
3. Exercise one complete authorized campaign through strategy, execution, evidence, verification, remediation and retest.
4. Connect one real detection tenant and one notification channel.
5. Add cloud/Kubernetes/AD adapters with required binaries and fixtures.
6. Design phishing and insider-threat modules only with explicit consent, privacy and safety controls.
7. Add sandbox/network/resource isolation, RLS, MFA/SSO and backup/restore drills.
8. Complete browser, race, load, chaos and rollback verification.

Detailed sequencing is in [DEVNOX_RECOMMENDED_DEVELOPMENT_ROADMAP.md](DEVNOX_RECOMMENDED_DEVELOPMENT_ROADMAP.md).
