# DEVNOX HUNTER — Complete Project Audit

**Audit date:** 2026-11-29  
**Repository:** `/home/asad/CascadeProjects/DEVNOX-HUNTER`  
**Go module:** `github.com/Autumn-27/artex`  
**Latest Git commit:** `56c2d8c README: use actual repo URL instead of placeholder`  
**Audit type:** read-only source, database, container, tool, build and local UI inspection

## 1. Executive verdict

DEVNOX HUNTER is a substantial autonomous security-assessment platform, not a UI mock-up. It has a real Go backend, PostgreSQL persistence, a large agent/tool runtime, traffic capture, evidence handling, findings verification, threat intelligence, remediation/retest records, advanced offensive-tool integrations and an API-backed Next.js console.

It is **not yet an enterprise-grade, fully integrated continuous-validation platform**. The strongest areas are web/API reconnaissance, scan ingestion, findings/evidence, traffic analysis, CVE intelligence and the planner/worker foundation. The largest gaps are first-class cloud/Kubernetes/identity connectors, authenticated role-matrix API testing, real EDR tenant validation, phishing and insider-risk workflows, durable campaign approval/resume, automatic final-stage remediation/detection/report execution, and consistent authorization/data-isolation enforcement.

The running deployment is healthy, but several important subsystems have **zero runtime records**. Code presence is therefore not treated as proof of operational maturity.

### Overall classification

**IMPLEMENTED BUT NOT FULLY VERIFIED**

This classification applies to the platform as a whole: core paths are implemented and many are tested, but full source-image reproducibility, complete browser E2E, complete race detection, real external integrations and enterprise authorization assurance were not established in this audit.

## 2. Status legend used in all reports

| Status | Meaning |
|---|---|
| IMPLEMENTED & VERIFIED | Implementation exists and relevant unit/integration/runtime evidence was observed in this audit. This does not imply universal external-target correctness. |
| IMPLEMENTED BUT NOT FULLY VERIFIED | Implementation exists, but one or more runtime, integration, browser, external-tenant or completeness checks were not completed. |
| PARTIALLY IMPLEMENTED | A meaningful subset exists, but the advertised end-to-end workflow is incomplete. |
| UI ONLY | Interface exists without a working backend path. |
| BACKEND ONLY | Backend exists without a corresponding user-facing workflow. |
| CONFIGURED BUT NOT FUNCTIONAL | Registration/configuration exists, but the current runtime cannot exercise it successfully. |
| BROKEN | An attempted functional path failed because of a defect rather than an environment limitation. |
| MISSING | No dedicated implementation was found; generic tools or skills alone do not count as the requested module. |

## 3. Audit basis and limitations

### Evidence actually collected

- Current source inventory: **4,595 non-test Go function/method declarations across 367 Go files**.
- Handler extraction: **377 API method/path pairs across 317 unique API paths**.
- Frontend: **42 pages**, including **36 authenticated main-console pages**, five authentication/setup pages and one public landing page.
- Database: **97 public tables**, **29 applied migrations**.
- Agents: **8**.
- Built-in tool records: **71**, all enabled and bound to all eight agents.
- Filesystem skills: **260**, all enabled for all eight agents; **2,080 visibility bindings**.
- Advanced tool modules: **14**, all enabled.
- MCP servers: **2 registered, both disabled**.
- Backend compile and `go vet`: passed.
- Explicit-package Go test suite: all 32 packages passed or had no test files.
- Frontend TypeScript check: passed.
- Frontend static production build: passed, 46 static routes generated.
- Frontend polling/replay/upload tests: **18/18 passed**.
- Local health and unauthenticated API rejection: verified.
- Runtime tool versions and executable paths: inspected.
- Temporary authenticated browser smoke: `/dashboard`, `/chat`, `/function/ai-usage` and `/function/attack-graph` rendered with no page/API errors before the run was interrupted.

### Important limitations

1. **The Git working tree already contained extensive modified and untracked application files before this audit.** The latest commit therefore does not identify the exact source used to build the running container.
2. The running backend reports Go **1.26.11**, while `go.mod` requires **1.26.10**. The Docker base image may supply the newer toolchain; this alone does not prove a stale deployment.
3. A full source Docker build was started but interrupted by the operator. No `devnox-hunter:audit-source` image was produced. Source-image reproducibility remains unverified.
4. The complete 36-page browser sweep was interrupted after four successful pages. The remaining pages were statically traced and production-built, not click-tested end-to-end.
5. The race run completed many packages successfully but did not produce a complete final suite result. It is reported as partial.
6. No real AWS/Azure/GCP, Kubernetes, AD/Entra, Sentinel, Splunk, Elastic, Defender or phishing tenant was exercised.
7. No destructive or unauthorized external target testing was performed.
8. Database row counts from `pg_stat_user_tables` are approximate operational counters, not transactional audit totals.

## 4. Architecture

### Backend

- Single Go `net/http` service in `server/server.go`.
- PostgreSQL via `pgx`; migrations in `db/migrations/`.
- SQLite/content-addressed traffic storage in `traffic/`.
- Embedded Next.js static UI using the `embedui` build tag.
- Norma-based agents and tool execution.
- Typed advanced-tool planner/runner in `advtool/`.
- Separate packages for attack graph, detection, verification, remediation, evidence, egress, guard, knowledge, MCP, notifications, reporting, secrets and dependency scanning.

### Frontend

- Next.js 16.4.6, React 19.2.7, TypeScript 5.9.
- Zustand state, React Hook Form, XYFlow/G6 graph rendering, Recharts, Tailwind and Biome.
- Central API client in `web/src/lib/api.ts`.
- JWT stored in `localStorage` and a JavaScript-set cookie under `artex_token`.

### Deployment

| Container | State at audit | Published address |
|---|---|---|
| `devnox-hunter-artex-1` | Up, healthy | `127.0.0.1:8797 -> 8787`, `127.0.0.1:8798 -> 8788` |
| `devnox-hunter-postgres-1` | Up, healthy | Internal only |
| `artex-artex-1` | Up, old stack untouched | `127.0.0.1:8787 -> 8787` |
| `artex-postgres-1` | Up, old stack untouched | Internal only |

DEVNOX uses `devnox-hunter_default`; the old ARTEX stack remains separate and running.

## 5. Runtime snapshot

| Area | Observed state |
|---|---:|
| Tasks | 5 |
| Conversations | 67 |
| Assets | 202 |
| Findings | 44 |
| Tool runs | 44 |
| Finding verifications | 7 |
| Finding retests | 1 |
| Coverage ledger rows | 289 |
| Traffic evidence snapshots | 118 |
| Finding/traffic bindings | 120 |
| Activity rows | 70,993 |
| Server log rows | 3,451 |
| LLM usage rows | 28,071 |
| NVD CVEs | 433,502 |
| NVD CPE rows | 2,163,409 |
| EPSS scores | 414,215 |
| KEV vulnerabilities | 1,808 |
| Exploit-DB metadata entries | 47,776 |
| Attack paths | 0 |
| Detection runs | 0 |
| Remediation records | 0 |
| Execution campaigns | 0 |
| Strategy decisions | 0 |
| Graph entities | 0 |
| HTTP sequences | 0 |

These zero-row tables are central to the audit conclusion: detection, campaigns, strategy, attack-path persistence, graph persistence, remediation and request-studio workflows are implemented but not operationally proven in this deployment.

## 6. Major findings

### 6.1 Strong implemented core

The platform has genuine implementations for:

- Chat and task creation, task controls, categories, companies, templates, archives and workspace files.
- Planner/worker/goal/intent/coverage loops.
- LLM profiles, provider formats, task chains, failover, usage accounting and pool health.
- Traffic capture, search, streams, HAR, replay, rewrite and intercept approval.
- Asset and scan ingestion, findings lifecycle, evidence, verification and retesting.
- NVD/CISA KEV/EPSS/Exploit-DB synchronization and task CVE matching.
- Attack-graph analytics and exports.
- Advanced tools including Nuclei, OSV, Kiterunner, JWT Tool, testssl, Masscan, Hydra, Ghidra, Metasploit, RouterSploit, Sliver, Empire and Starkiller assets.
- Detection connector models, remediation lifecycle, notifications, reports and ScopeSentry synchronization.

### 6.2 Authorization is inconsistent

`server/identity.go:42` provides `adminOnly`, and user-management/settings routes use it. However, current route registration in `server/server.go` leaves many shared management routes without `adminOnly`, including:

- Agents and prompts: `server/server.go:1222-1242`.
- Tools/custom tools: `server/server.go:1244-1251`.
- MCP: `server/server.go:1253-1257`.
- Most skill mutation routes: `server/server.go:1265-1277`.
- Task categories/templates: `server/server.go:927-935`.
- Most company routes: `server/server.go:1107-1112`.
- Advanced-tool configuration/execution: `server/server.go:988-1001`.

The inspected handlers do not consistently perform an internal role check. This is a **source-confirmed authorization design gap**. It was not exploit-tested against a member account in this audit.

### 6.3 Per-user isolation is partial

`server/identity.go` implements task/conversation/finding ownership middleware and `traffic/ownership.go` scopes traffic. Legacy ownerless rows are member-inaccessible. Remaining source-level concerns include:

- Source-task inheritance and some company joins without complete owner predicates.
- Cross-task orchestration tools without an independent ownership check.
- Batch conversation deletion without an explicit ownership check in the inspected path.
- Global trigger scans that include other users’ task details.
- Assets intentionally shared rather than tenant-private.
- No established PostgreSQL row-level security as a second isolation boundary.

### 6.4 Autonomous execution is real but incomplete

The planner/worker system can explore, choose tools, record findings, verify evidence and chain work. The main agent is primarily a steering interface. Campaigns support start authorization, limits, pause/resume/cancel, approvals, events and checkpoints.

However:

- Campaign approvals are memory-only.
- Interrupted campaigns are parked rather than durably resumed.
- Final verify/remediate/detect/report stages are not automatically dispatched as a complete closed loop.
- Current runtime has zero campaign and strategy-decision rows.
- External NVIDIA HTTP 429 responses caused LLM-chain exhaustion/timeouts for tasks 20, 29 and 30. This is provider quota exhaustion, not proof of a code defect.

### 6.5 Enterprise assessment modules are mostly missing as first-class workflows

Cloud, Kubernetes, AD/Entra, phishing and insider-threat coverage is largely procedural skills plus generic Bash/tools. The runtime lacks `aws`, `az`, `gcloud`, `kubectl`, `bloodhound-python` and `impacket-getNPUsers`. Generic skill presence must not be mistaken for a working connector or assessment workflow.

### 6.6 MCP is configured but not operational

Two MCP servers are registered and disabled; `mcp_tools_cache` and `agent_visibility` are empty. The Playwright CLI is installed at 0.1.22 and bundled Chromium exists, but `playwright-cli open` defaults to a missing Chrome channel at `/opt/google/chrome/chrome`. Direct Playwright Core with the bundled Chromium works. The browser MCP path is therefore not functional without corrected browser configuration.

### 6.7 Container isolation is containment, not a sandbox

Positive controls:

- `no-new-privileges:true`.
- Not privileged.
- No explicit capability additions.
- Agent child processes default to UID/GID `10001:10001`.
- JWT/secret/MITM keys are not readable by the executor.
- Per-task run directories and `exec-home` are constrained.

Residual risk:

- The backend process runs as root.
- Root filesystem is writable.
- No memory, CPU, PID or user-namespace limits are configured.
- Docker network egress is not restricted at the container boundary.
- `SECURITY.md` documents remaining root path/symlink races and explicitly calls the model containment, not a sandbox.

### 6.8 Frontend quality gates fail

- TypeScript: passed.
- Static build: passed.
- Polling/replay/upload tests: 18/18 passed.
- Biome: failed with **216 errors, 254 warnings and 905 infos** across 177 checked files.
- i18n: failed with **207 missing `tr.json` entries**.
- `npm audit`: **21 vulnerabilities — 1 critical, 12 high, 8 moderate**. Direct flagged packages include `shadcn` and `zod`; `proxy-addr` is the critical transitive finding.

### 6.9 Operational data protection needs work

- Traffic capture stores plaintext by design (`traffic/traffic.go`).
- MITM failures can fail open and leave traffic unrecorded (`traffic/traffic.go:219`).
- No automated off-host backup/restore verification was found.
- Data, keys and skills are bind-mounted; PostgreSQL uses a named volume.
- JWT in `localStorage` increases the impact of any XSS.
- Detailed `llm_records` are disabled (`llm_record=false`), although aggregate usage is recorded.

## 7. Security assessment module scorecard

| Module | Status | Current reality |
|---|---|---|
| Internal Network Pentesting | PARTIALLY IMPLEMENTED | Nmap/Masscan/Nuclei/credential and skill coverage; no dedicated internal assessment workflow. |
| Web Application Pentesting | PARTIALLY IMPLEMENTED | Strong scanning/evidence path; authenticated role-matrix workflow is missing. |
| API Security Testing | PARTIALLY IMPLEMENTED | HTTP sequences, Kiterunner and ingestion exist; no OpenAPI/Swagger import and assessment workflow. |
| Cloud Security — AWS/Azure/GCP | MISSING | Procedural skills only; no connectors, collectors or cloud-native assessment runner. |
| Kubernetes Security | MISSING | Skills only; `kubectl` and cluster connector absent. |
| Active Directory / Entra ID | MISSING | Skills only; no Bloodhound/Impacket/Graph/S2D workflow or identity connector. |
| Network Segmentation Validation | MISSING | Generic port scanning is not trust-boundary validation. |
| Phishing Security Assessment | MISSING | Social-engineering skill only; no campaign, sending, tracking or results workflow. |
| EDR/XDR Detection Validation | PARTIALLY IMPLEMENTED | Sentinel/Splunk/Elastic/Defender adapters and UI exist; fixture-tested, no real tenant runs. |
| Insider Threat Detection | MISSING | No dedicated insider-risk data model or assessment workflow. |
| Attack Path Discovery and Proof | IMPLEMENTED & VERIFIED | Analytics/evidence model and tests exist; no persisted runtime paths yet. |
| Vulnerability Discovery and Verification | IMPLEMENTED & VERIFIED | 44 findings and seven verification records; tests pass; external accuracy not independently re-tested. |
| Remediation and Continuous Validation | PARTIALLY IMPLEMENTED | Lifecycle, fix plans and retests exist; no continuous closed loop or remediation records in runtime. |

## 8. What is genuinely autonomous?

Implemented:

- LLM-driven planner and worker loops.
- Dynamic selection from a large tool catalog.
- Iterative tool chaining within worker/intent execution.
- Goal, intent, hint, coverage and constraint updates.
- Task control, steering, pause/resume/rerun and archive operations.
- Strategy generation/approval/control APIs.
- Campaign start/pause/resume/cancel/approval APIs.
- Finding verification, retest and remediation verification paths.
- Scheduled triggers and notifications.

Still manual or incomplete:

- Initial account approval and LLM credentials.
- Durable approval across restarts.
- Full campaign recovery after process interruption.
- Automatic execution of final remediation/detection/report stages.
- Real tenant connector setup and validation.
- Cloud/Kubernetes/identity/phishing/insider assessment workflows.
- Consistent least-privilege agent/tool/skill assignment.

## 9. Tools and skills reality

- All 71 built-in tools are enabled for all eight agents. This is broad capability, not least privilege.
- All 260 skills are enabled for all eight agents. Several cover persistence, evasion, C2, webshells and credential attacks; skill content is a supply-chain and prompt-instruction risk.
- Fourteen advanced modules are enabled with empty configuration objects.
- Most advanced binaries are installed and executable.
- Empire integration is read-only metadata/listener/module/agent inspection; it is not a complete Empire operation console.
- Sliver supports server/implant generation, but session data is metadata-only.
- Masscan still depends on raw-socket privilege in the agent execution context.
- Starkiller assets exist under `/opt/starkiller`; there is no standalone `starkiller` CLI, which is not itself a defect because the backend serves/synchronizes the assets.

## 10. UI and API reality

The UI is substantive and API-backed. No entire main page was confirmed as purely decorative. Pages that do not directly import `api` delegate to child components/hooks, including attack graph, dependencies, secrets, fix planner, verification, agent detail, intercept approvals and logs.

Verification limits:

- Four main pages passed the authenticated local browser smoke before interruption.
- All pages passed TypeScript compilation and static export.
- Direct `api.*` method mappings were extracted for every page.
- Complete button/form click-through, save operations, permission behavior, loading/error/empty states and member-vs-admin UI differences were not fully exercised.
- Public landing-page claims are broader than the implemented first-class modules, especially for cloud, Kubernetes, identity, phishing and continuous validation.

## 11. Confirmed issues versus potential risks

### Source/runtime-confirmed issues

- Shared management routes lack consistent administrator guards.
- Per-user ownership enforcement has source-level gaps.
- Both MCP servers are disabled and browser MCP defaults to a missing Chrome channel.
- Biome and i18n checks fail.
- Frontend dependency audit reports 21 vulnerabilities.
- Container has no CPU/memory/PID limits and runs the backend as root with a writable root filesystem.
- Several key autonomous/validation tables have zero runtime rows.
- Full Docker source build and complete browser/race suites were not completed.

### Potential risks requiring dedicated testing

- Member-to-admin privilege escalation through unguarded management routes.
- Cross-user data exposure through inheritance, joins, batch operations or trigger scans.
- Root filesystem read/write escalation through documented symlink/path races.
- XSS-to-session compromise because JWTs are readable by JavaScript.
- External provider outage/quota causing autonomous stalls.
- Secret exposure through traffic/evidence/report exports.
- Supply-chain compromise through globally mutable skills/custom tools/MCP configuration.

## 12. Deliverables

1. `DEVNOX_COMPLETE_PROJECT_AUDIT.md` — executive and whole-system audit.
2. `DEVNOX_FEATURE_INVENTORY.md` — feature-by-feature status and trace.
3. `DEVNOX_MODULE_BY_MODULE_AUDIT.md` — packages, services, database and declaration index.
4. `DEVNOX_TOOLS_AND_SKILLS_AUDIT.md` — all tools, skills, MCP and binaries.
5. `DEVNOX_AUTONOMOUS_ENGINE_AUDIT.md` — planner/worker/campaign/strategy reality.
6. `DEVNOX_UI_AND_API_AUDIT.md` — pages, interactions and complete API inventory.
7. `DEVNOX_TESTING_AND_RUNTIME_REPORT.md` — executed checks, failures and limitations.
8. `DEVNOX_SECURITY_AUDIT.md` — controls, confirmed gaps and risks.
9. `DEVNOX_MISSING_FEATURES_AND_GAPS.md` — missing capabilities and technical debt.
10. `DEVNOX_RECOMMENDED_DEVELOPMENT_ROADMAP.md` — prioritized path to enterprise readiness.

## 13. Final assessment

DEVNOX HUNTER already has the hard parts of an autonomous assessment engine: a broad agent runtime, real execution tooling, persistence, evidence, verification, traffic and a large API surface. The next development phase should not be “more skills.” It should be **authorization correctness, durable autonomous orchestration, reproducible verification, real assessment connectors and closed-loop continuous validation**.

The platform should be treated as a capable security-assessment workbench and autonomous-agent foundation, not yet as a fully verified enterprise continuous-validation product.
