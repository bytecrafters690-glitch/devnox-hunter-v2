# DEVNOX HUNTER — Complete Feature Inventory

**Audit date:** 2026-11-29  
**Scope:** current source plus running DEVNOX Docker deployment  
**Rule:** every feature receives exactly one status. “Verified” means evidence observed in this audit, not universal correctness against every external target.

## 1. Platform, identity and administration

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-001 | Embedded local deployment | Go server serves the exported Next.js UI; `build.sh`, `Dockerfile.local`, `start.sh`, `server/server.go`. | IMPLEMENTED & VERIFIED | Both DEVNOX containers healthy; old ARTEX stack separate and untouched. Full source-image rebuild was interrupted. |
| F-002 | Health and readiness | `/api/health`, `/api/ready`; UI/static assets served by backend. | IMPLEMENTED & VERIFIED | Internal `8787` and published `8797` returned HTTP 200. |
| F-003 | Public landing page | `web/src/app/(external)/page.tsx`; static production route. | IMPLEMENTED & VERIFIED | Build passed. Marketing claims exceed first-class cloud/Kubernetes/identity/phishing capability. |
| F-004 | Initial administrator setup | `/api/auth/init`, `/api/auth/status`, `/setup`; `server/auth.go`. | IMPLEMENTED & VERIFIED | Current administrator is initialized. Setup-token logging is sensitive operational behavior. |
| F-005 | Administrator login | `/api/auth/login`; HS256 JWT; legacy `ARTEX`/`DEVNOX HUNTER`/`DEVNOX` usernames. | IMPLEMENTED & VERIFIED | Temporary one-hour administrator session authenticated local dashboard smoke. |
| F-006 | Member login | `/api/auth/login`; bcrypt user password, `users` table, token version. | IMPLEMENTED BUT NOT FULLY VERIFIED | Source/tests exist; complete member browser login and UI permission matrix were not run. |
| F-007 | Registration and approval | `/api/auth/register`, `/api/users/{id}/approve`; `users.status`, `approved_at`, `approved_by`; register UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend and UI exist. Email ownership verification and registration-disable setting are absent. |
| F-008 | Password change | `/api/auth/change-password`; password-version invalidation. | IMPLEMENTED BUT NOT FULLY VERIFIED | Source and tests exist; browser flow not completed. |
| F-009 | Forgot/reset password | `/api/auth/forgot`, `/api/auth/reset`, `/api/auth/reset/validate`; `password_resets`; mailer. | IMPLEMENTED BUT NOT FULLY VERIFIED | Two reset rows exist. Real email delivery and expiry behavior were not externally verified. |
| F-010 | Admin/member roles | `server/identity.go`, `db/users.go`, admin-only user routes. | PARTIALLY IMPLEMENTED | User/settings routes are guarded; many agent/tool/MCP/skill/template/company/advanced-tool routes are not consistently admin-only. |
| F-011 | Per-user data isolation | `server/identity.go`, `traffic/ownership.go`, owner columns and scoped DB queries. | PARTIALLY IMPLEMENTED | Main task/conversation/finding/traffic scoping exists; inheritance, joins, batch deletion, orchestration and trigger scans have gaps. Assets are shared. |
| F-012 | Session invalidation | JWT `pwd`/`uv` claims; `users.token_version`; password/role/disable changes. | IMPLEMENTED & VERIFIED | Auth tests pass. No MFA or SSO/OIDC. |
| F-013 | Login throttling | `server/login_limit.go`; IP-based login controls. | IMPLEMENTED & VERIFIED | Unit coverage exists. No per-account lockout or distributed limiter. |
| F-014 | Settings management | `/api/settings`, `/api/config/effective`; admin-only read/write; settings UI. | IMPLEMENTED & VERIFIED | 51 setting rows. Some feature flags are permissive by design. |
| F-015 | Server logs and audit views | `/api/logs`, `/api/logs/stream`, `/api/logs/history`, `/api/audit`; `server_logs`, `activity`. | IMPLEMENTED & VERIFIED | Final recheck: 3,451 server logs and 70,993 activity rows. Full log redaction guarantees were not independently audited. |
| F-016 | Notifications | DingTalk, Feishu, WeCom, webhook, Telegram and email; `notify/`, notification tables and UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | 69 events but zero channels/deliveries; no real destination tested. |

## 2. Chat, conversations and tasks

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-017 | Streaming chat | `/api/chat`, conversation message APIs; `agent/chat.go`, `server/conversations.go`, chat page. | IMPLEMENTED & VERIFIED | `/chat` passed authenticated browser smoke without page/API errors. Provider quota can still interrupt generation. |
| F-018 | Conversation management | Create, rename, pin, delete, batch delete, stop, profile selection, history and message detail. | PARTIALLY IMPLEMENTED | Core APIs/UI exist; batch deletion ownership check is a source-level gap. |
| F-019 | Chat attachments | `/api/chat/upload`; task/session/staging scopes; upload tests. | IMPLEMENTED BUT NOT FULLY VERIFIED | Seven upload tests pass, including 512 MiB boundaries. Browser upload not completed. |
| F-020 | Chat-created tasks | Chat parsing/orchestration creates owned tasks; ownership regression tests. | IMPLEMENTED BUT NOT FULLY VERIFIED | Prior fixes/tests exist; a fresh end-to-end chat-to-task run was not repeated in this audit. |
| F-021 | Task CRUD | `/api/tasks` family; `db/tasks.go`, task list/detail pages. | IMPLEMENTED BUT NOT FULLY VERIFIED | Five runtime tasks; tests pass. Complete browser CRUD not exercised. |
| F-022 | Task categories | `/api/task-categories`; `task_categories`; task UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Routes are not admin-only; browser mutations not tested. |
| F-023 | Companies and scope | `/api/companies`; `companies`, `company_scope`; assets page. | PARTIALLY IMPLEMENTED | Zero company rows; several routes lack admin/owner restrictions. |
| F-024 | Task templates | `/api/task-templates`; `task_templates`; task creation UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | One runtime template; routes not admin-only. |
| F-025 | Task controls | Pause, resume, stop, rerun, batch control; `/api/tasks/{id}/control`. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend tests and UI exist; full lifecycle browser test not completed. |
| F-026 | Task archive/restore | `/api/task-archives`, batch archive/restore/delete; `archivestore/`. | IMPLEMENTED & VERIFIED | Archive package tests pass; zero current archive rows. |
| F-027 | Task scope and constraints | `task_scope`, `task_constraints`; scope/constraint APIs and forms. | IMPLEMENTED & VERIFIED | 78 scope rows and zero constraint rows; gate tests pass. Permissive defaults reduce protection when no allow-list is configured. |
| F-028 | Task credentials | `task_credentials`; save/list tools and task forms. | IMPLEMENTED BUT NOT FULLY VERIFIED | Two runtime rows. Secret-at-rest and export redaction require dedicated review. |
| F-029 | Task LLM assignment | `/api/tasks/{id}/llm`, `/api/tasks/{id}/llm/resolution`; task detail UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Runtime task chains exist; provider quota failures observed. |
| F-030 | Task reports and outcome | `/api/report`, task outcome/report-state APIs and finding report UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend/report tests pass; generated client report not manually reviewed. |
| F-031 | Workspace files | `/api/workspace/*`; confined Read/Write/Edit/LS/Glob/Grep tools. | IMPLEMENTED BUT NOT FULLY VERIFIED | Confinement tests and `os.Root` protections exist; complete browser upload/download/write flow not tested. |
| F-032 | Side questions | `sidequestion/`, `/api/side-questions/*`, chat UI integration. | IMPLEMENTED & VERIFIED | 419 side-question sessions at final recheck; package tests pass. |

## 3. Agents, planning and LLM

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-033 | Eight-agent organization | `agents` table: goals, planner, mainagent, worker, auto, pentest, reporter, retester. | IMPLEMENTED & VERIFIED | Eight rows; all tools/skills bound to every agent, so least privilege is not implemented. |
| F-034 | Planner loop | `agent/planner.go`; exploration, hints, intents, tools and compaction. | IMPLEMENTED BUT NOT FULLY VERIFIED | Agent tests pass; live planner runs hit external LLM 429s. |
| F-035 | Worker loop | `agent/worker.go`; bounded tool execution, findings, verification and traces. | IMPLEMENTED BUT NOT FULLY VERIFIED | Runtime traces and tool runs exist; no complete deterministic autonomous acceptance suite. |
| F-036 | Main-agent steering | `agent/mainagent.go`; operator messages and task steering. | IMPLEMENTED & VERIFIED | Primarily a steering interface, not the autonomous intent-generation loop. |
| F-037 | Goals | `agent/goals.go`, `server/goals.go`, goals APIs/UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Goal gate defaults off; complete goal-to-proof loop not operationally proven. |
| F-038 | Intents | Intent graph, rerun, control, messages and blocked rerun APIs. | IMPLEMENTED BUT NOT FULLY VERIFIED | Exploration data exists; blocked-intent recovery not browser-tested. |
| F-039 | Coverage ledger | `coverage_ledger`, history, graph and recording tools. | IMPLEMENTED & VERIFIED | 289 ledger rows and 303 history rows; package/server tests pass. |
| F-040 | Orchestration tools | `spawn_task`, hints, steering, worker traces and evidence binding. | PARTIALLY IMPLEMENTED | Capability exists; cross-task ownership enforcement is incomplete. |
| F-041 | LLM provider support | Anthropic, OpenAI Chat Completions, OpenAI Responses and Ollama; `agent/provider.go`. | IMPLEMENTED BUT NOT FULLY VERIFIED | Provider tests pass; real NVIDIA endpoint returned quota 429s. |
| F-042 | LLM profiles | `/api/llm/profiles`; private/global profiles; LLM UI. | IMPLEMENTED & VERIFIED | Two runtime profiles; CRUD and ownership tests exist. |
| F-043 | LLM chains and failover | `task_llm_profiles`, chain rotation, quota/failure advancement. | IMPLEMENTED BUT NOT FULLY VERIFIED | Chain exhaustion observed after repeated provider 429s. |
| F-044 | LLM pool | Circuit breakers, cooldowns, health and reset; `llmpool/`. | IMPLEMENTED & VERIFIED | Package tests pass; one health row. Pool is enabled. |
| F-045 | LLM usage accounting | `llm_usage`, token dashboards and pricing. | IMPLEMENTED & VERIFIED | 28,071 usage rows. |
| F-046 | Detailed LLM records | `llmrec/`, `/api/llm/records`, records UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Package tests pass; runtime `llm_record=false` and zero record rows. |
| F-047 | Prompt variables and versions | `agent_prompts`, `agent_prompt_vars`, agent prompt APIs/UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Eight variables and nine prompts; complete preview/reset UI flow not tested. |
| F-048 | Agent triggers | `/api/agents/{key}/triggers`; `agent_triggers`, `db/triggers.go`. | IMPLEMENTED BUT NOT FULLY VERIFIED | One runtime trigger; cross-user trigger scan concerns remain. |

## 4. Tools, skills, MCP and knowledge

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-049 | Built-in tool catalog | `tools` table, `agent/toolcatalog.go`, tool UI. | IMPLEMENTED & VERIFIED | 71 enabled tools, all bound to all eight agents. |
| F-050 | Filesystem skills | `skills/`, `server/skill_zip.go`, skill editor/upload/visibility UI. | IMPLEMENTED & VERIFIED | 260 skills and 2,080 bindings. Global tree is member-mutable at route level. |
| F-051 | Skill usage ledger | `db/skill_usage.go`, `/api/skills/{name}/usage`. | IMPLEMENTED & VERIFIED | 15 usage rows; arguments are metered by length rather than stored as text. |
| F-052 | Custom tools | Command, Python and HTTP tools; `/api/tools/custom*`; `server/customtool.go`. | IMPLEMENTED BUT NOT FULLY VERIFIED | Dry-run/guard machinery and tests exist; no complete browser-created custom-tool execution. |
| F-053 | MCP support | stdio, HTTP, SSE discovery and policy; `mcphttp/`, `server/mcpdiscover.go`. | CONFIGURED BUT NOT FUNCTIONAL | Two servers registered, both disabled; zero cached tools/visibility rows. |
| F-054 | Browser Playwright MCP | Registered stdio browser server; Playwright CLI skill. | CONFIGURED BUT NOT FUNCTIONAL | CLI 0.1.22 exists, but default launch expects missing `/opt/google/chrome/chrome`; bundled Chromium works only with explicit configuration. |
| F-055 | AboutSecurity knowledge libraries | `knowledge/`, `vuln_lookup`, `payload_lookup`, `wordlist_lookup`. | IMPLEMENTED & VERIFIED | Read-only mounted corpus, bounded lookup, seeded for every agent. |
| F-056 | Curated CVE knowledge | `cvekb/`, `/api/cve-knowledge`, CVE UI. | IMPLEMENTED & VERIFIED | Embedded curated corpus; explicitly not a global CVE database. |
| F-057 | Advanced-tool framework | `advtool/`, `/api/advanced-tools`, advanced-tools UI. | PARTIALLY IMPLEMENTED | 14 enabled modules; typed shell-free execution, but some operations are read-only/metadata-only or privilege-dependent. |
| F-058 | ScopeSentry sync | `/api/sync/scopesentry/*`, sync UI and MCP registration. | IMPLEMENTED BUT NOT FULLY VERIFIED | APIs/UI exist; external ScopeSentry project sync was not verified and MCP is disabled. |

## 5. Assets, traffic, findings and evidence

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-059 | Asset inventory | `/api/assets`, asset tools, `db/assets.go`, assets page. | IMPLEMENTED & VERIFIED | 202 assets and 212 task links; assets are intentionally shared. |
| F-060 | Scan ingestion | Nmap XML, Nuclei/HTTPx/FFuf JSONL, BBOT events and SARIF; ingestion tools. | IMPLEMENTED & VERIFIED | Tests and runtime findings exist. BBOT scope trust behavior is documented in `SECURITY.md`. |
| F-061 | Traffic capture | Recording proxy on 8788, SQLite/content-addressed store; `traffic/traffic.go`. | IMPLEMENTED BUT NOT FULLY VERIFIED | Capture setting true; plaintext storage and fail-open behavior are material limitations. |
| F-062 | Traffic search and streams | `/api/traffic`, `/api/traffic/stream`, traffic tools and UI. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend tests pass; complete live browser stream not verified. |
| F-063 | HAR import/export | `/api/traffic/import/har`, `/api/traffic/export/har`; `traffic/har.go`. | IMPLEMENTED & VERIFIED | HAR tests pass. |
| F-064 | Traffic replay | `/api/traffic/replay`; replay parser and safety tests. | IMPLEMENTED & VERIFIED | Eight replay tests pass. |
| F-065 | HTTP request studio | `http_sequences`, sequence CRUD/run APIs and page. | IMPLEMENTED BUT NOT FULLY VERIFIED | Package/server tests pass; zero runtime sequence rows. |
| F-066 | Rewrite rules | `/api/traffic/rewrite-rules`; `traffic/rewrite/`; intercept UI. | IMPLEMENTED & VERIFIED | Tests pass; rules are explicitly fail-open and not a security control. |
| F-067 | Intercept approvals | Pending requests, decisions, batch decisions, always-allow; `intercept/`. | IMPLEMENTED BUT NOT FULLY VERIFIED | 11 pending rows; complete operator decision flow not browser-tested. |
| F-068 | Target pins and exemptions | Target-pin revoke and target-gate exemption APIs. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend tests exist; zero current pins/exemptions. |
| F-069 | Findings lifecycle | Findings list/detail/update/delete/bulk status/report state; `db/findings.go`. | IMPLEMENTED & VERIFIED | 44 findings; server tests pass. |
| F-070 | Finding verification | `/verify_finding`, verification APIs and workbench; `verification/`. | IMPLEMENTED & VERIFIED | Seven verification rows; 52 verification functions; tests pass. |
| F-071 | Evidence storage | SHA-256 evidence store, snapshots and finding/traffic binding. | IMPLEMENTED & VERIFIED | 118 snapshots and 120 bindings; evidence tests pass. |
| F-072 | Attack graph | `attackgraph/`, graph/attack-path APIs and graph UI. | IMPLEMENTED & VERIFIED | Analytics-only; tests pass. Zero persisted runtime paths/entities. |
| F-073 | Graph exports | JSON, GraphML and DOT export routes. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend implementation/tests exist; exported artifacts not manually opened. |
| F-074 | Findings export | `/api/exploration/findings/export`; evidence/finding ZIP paths. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend exists; complete export content/redaction review not performed. |

## 6. Intelligence, scanning and advanced tooling

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-075 | NVD synchronization | `server/nvd.go`, `nvd_cves`, `nvd_cve_cpes`, sync APIs/UI. | IMPLEMENTED & VERIFIED | 433,502 CVEs and 2,163,409 CPE rows; sync state present. |
| F-076 | CISA KEV | `kev_vulnerabilities`, sync and enrichment. | IMPLEMENTED & VERIFIED | 1,808 rows. |
| F-077 | EPSS | `epss_scores`, daily model sync and prioritization. | IMPLEMENTED & VERIFIED | 414,215 rows. |
| F-078 | Exploit-DB metadata | `server/exploitdb.go`, `exploitdb_entries`, metadata-only UI. | IMPLEMENTED & VERIFIED | 47,776 rows; no exploit source is stored or executed by this feature. |
| F-079 | Task CVE matching | Asset versions vs NVD CPE ranges; task snapshots/matches. | IMPLEMENTED & VERIFIED | Three snapshot rows; matches are leads, not exploit proof. |
| F-080 | Dependency scanning | OSV scanner integration and dependency findings. | IMPLEMENTED BUT NOT FULLY VERIFIED | OSV 2.7.1 installed; tests pass; no fresh browser-run dependency scan. |
| F-081 | Secret scanning | `secretscan/`, secret findings and redaction. | IMPLEMENTED BUT NOT FULLY VERIFIED | Package tests pass; runtime scan accuracy not independently sampled. |
| F-082 | Nuclei module | Typed scan planning/execution and parsing. | IMPLEMENTED & VERIFIED | v3.11.1 executable; parser/tests exist. |
| F-083 | Kiterunner module | API path discovery and result parsing. | IMPLEMENTED & VERIFIED | kr 1.0.2 executable. |
| F-084 | JWT Tool module | JWT decode/validation and typed operations. | IMPLEMENTED BUT NOT FULLY VERIFIED | Installed; CLI does not support `--version`, so version probe was inconclusive. |
| F-085 | testssl module | TLS/cipher analysis. | IMPLEMENTED & VERIFIED | testssl 3.2.1 executable. |
| F-086 | Masscan module | High-speed port scanning. | PARTIALLY IMPLEMENTED | 1.3.2 installed; agent execution depends on raw-socket privilege. |
| F-087 | Hydra module | Credential testing with custom modules. | IMPLEMENTED BUT NOT FULLY VERIFIED | Hydra 9.4 installed and agent-dispatchable; no live credential test performed. |
| F-088 | Ghidra module | Headless reverse engineering. | IMPLEMENTED & VERIFIED | Ghidra 12.2 launcher uses Temurin JDK 25; usage output verified. |
| F-089 | Metasploit module | Module/exploit planning and execution. | IMPLEMENTED BUT NOT FULLY VERIFIED | Framework 6.5.13-dev installed; no exploit run performed. |
| F-090 | RouterSploit module | Module checks/exploit operations. | IMPLEMENTED BUT NOT FULLY VERIFIED | `rsf` works with deprecation warning; no live exploit run. |
| F-091 | Sliver module | Server start, implant generation and session metadata. | PARTIALLY IMPLEMENTED | v1.7.9 installed; session data is metadata-only. |
| F-092 | Empire module | Health, listeners, modules and agent metadata. | PARTIALLY IMPLEMENTED | `empire-server` help works; integration is read-only. |
| F-093 | Starkiller module | Empire UI asset synchronization/launch. | IMPLEMENTED & VERIFIED | `/opt/starkiller` exists; no standalone CLI is required by the backend design. |
| F-094 | SecLists/AboutSecurity corpus | Read-only wordlists and lookup integration. | IMPLEMENTED & VERIFIED | Mounted at `/opt/seclists/aboutsecurity:ro`. |

## 7. Autonomous execution and continuous validation

| ID | Feature | Purpose and implementation trace | Status | Limitations / evidence |
|---|---|---|---|---|
| F-095 | Strategy engine | Generate, refresh, approve and control strategy; `strategy/`. | IMPLEMENTED BUT NOT FULLY VERIFIED | Tests pass; zero strategy decisions/versions in runtime. |
| F-096 | Execution campaigns | Supervised/autonomous campaigns, limits, approvals, events and checkpoints. | PARTIALLY IMPLEMENTED | Zero campaign rows; approvals memory-only; interrupted campaigns are parked. |
| F-097 | Scheduler | Interval/finding/goal/timeout/tool/task triggers. | IMPLEMENTED BUT NOT FULLY VERIFIED | Five scheduler-state rows; full trigger matrix not exercised. |
| F-098 | Detection validation | Sentinel, Splunk, Elastic and Defender adapters; detection APIs/UI. | PARTIALLY IMPLEMENTED | Fixture-tested; zero connectors/runs; no real tenant integration. |
| F-099 | Remediation lifecycle | Remediation records/events/timeline and transitions. | PARTIALLY IMPLEMENTED | Backend/UI exist; zero remediation rows; no automatic closed loop. |
| F-100 | Fix planner | Prioritized remediation advice and retest context. | IMPLEMENTED BUT NOT FULLY VERIFIED | Backend/component exist; plan does not apply fixes. |
| F-101 | Retest worker | Durable retest scheduling, run, cancel and reschedule. | IMPLEMENTED BUT NOT FULLY VERIFIED | One retest row; full lifecycle not browser-tested. |
| F-102 | Remediation verification | Before/after verification; “fix applied” alone cannot resolve a finding. | IMPLEMENTED BUT NOT FULLY VERIFIED | Tests exist; zero remediation verification rows. |
| F-103 | Continuous validation loop | Automatic reassessment, remediation, retest and detection feedback. | PARTIALLY IMPLEMENTED | Components exist but final stages are not automatically dispatched as one durable loop. |

## 8. Requested security assessment modules

| ID | Module | Status | Working subset | Missing subset |
|---|---|---|---|---|
| F-104 | Internal Network Pentesting | PARTIALLY IMPLEMENTED | Nmap, Masscan, Nuclei, credentials, internal-recon skill. | Dedicated internal assessment workflow, host-role matrix and segmentation evidence. |
| F-105 | Web Application Pentesting | PARTIALLY IMPLEMENTED | Crawling, scanning, XSS/SQLi tools, findings and verification. | Authenticated role-matrix testing and business-logic workflow. |
| F-106 | API Security Testing | PARTIALLY IMPLEMENTED | Kiterunner, HTTP sequences, replay, SARIF, API skills. | OpenAPI/Swagger import, schema-aware auth/role testing. |
| F-107 | Cloud Security — AWS | MISSING | AWS procedural skills and generic Bash/credentials. | AWS connector, collector, IAM/resource/post-exploitation workflow. |
| F-108 | Cloud Security — Azure | MISSING | Azure procedural skills. | Azure connector, Graph/Resource Manager workflow. |
| F-109 | Cloud Security — GCP | MISSING | GCP procedural skills. | GCP connector, IAM/asset/post-exploitation workflow. |
| F-110 | Kubernetes Security | MISSING | Kubernetes skills. | `kubectl`, cluster connector, RBAC/network/workload assessment. |
| F-111 | Active Directory / Entra ID | MISSING | AD/Entra procedural skills. | Bloodhound/Impacket/Graph tooling and attack-path workflow. |
| F-112 | Network Segmentation Validation | MISSING | Generic port scanning. | Trust-boundary policy model and actual reachability proof. |
| F-113 | Phishing Security Assessment | MISSING | Social-engineering skill. | Campaign management, sending, tracking, approvals and results. |
| F-114 | EDR/XDR Detection Validation | PARTIALLY IMPLEMENTED | Four connector adapters and evaluation APIs/UI. | Real tenant credentials, endpoint simulation and measured detection coverage. |
| F-115 | Insider Threat Detection | MISSING | No dedicated implementation. | Insider-risk signals, case workflow and assessment model. |
| F-116 | Attack Path Discovery and Proof | IMPLEMENTED & VERIFIED | Evidence-weighted analytics, validation states and exports. | Runtime persisted paths and external proof corpus. |
| F-117 | Vulnerability Discovery and Verification | IMPLEMENTED & VERIFIED | Multi-source ingestion, findings, proof levels and verification. | Independent accuracy benchmark across external targets. |
| F-118 | Remediation and Continuous Validation | PARTIALLY IMPLEMENTED | Lifecycle, fix plans, retest scheduling and verification. | Automatic durable closed loop and operational records. |

## 9. Inventory conclusion

The platform contains **118 distinct inventoried capabilities**. The dominant pattern is strong generic assessment infrastructure combined with incomplete first-class workflows for the requested enterprise domains. Development should prioritize depth, authorization correctness and closed-loop evidence over adding more procedural skills.
