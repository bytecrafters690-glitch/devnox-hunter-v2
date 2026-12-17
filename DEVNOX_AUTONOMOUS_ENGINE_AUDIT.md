# DEVNOX HUNTER — Autonomous Engine Audit

**Audit date:** 2026-11-29  
**Engine verdict:** IMPLEMENTED BUT NOT FULLY VERIFIED

DEVNOX has a substantial task engine, but “autonomous” means several different things in this repository: conversational task launch, LLM planner/worker execution, controlled campaign execution, and operator-driven retesting. These are related but are not one proven end-to-end closed loop.

## 1. Live runtime evidence

| Evidence | Current value | Interpretation |
|---|---:|---|
| Agents | 8 | All enabled. |
| Tasks | 5 | Four `done`, one `created`; no task currently running. |
| Explorations | 5 | Graph/exploration state exists. |
| Exploration nodes | 1,092 | Intents/findings/steps have been recorded. |
| Coverage ledger | 289 | Coverage tracking has been exercised. |
| Tool runs | 44 | 30 completed, 13 failed, one cancelled. |
| Findings | 44 | Ten verified, 31 unverified, three false-positive. |
| Finding workflow | 44 `pending` | Verification state and remediation workflow are separate. |
| Finding verifications | 7 | Four `not_tested`, three `rejected`; no accepted live verification in this table. |
| Finding retests | 1 | Retest persistence exists and has minimal use. |
| Remediation records/verifications | 0 / 0 | Full remediation lifecycle is not proven by runtime data. |
| Strategy versions/decisions | 0 / 0 | Strategy engine exists but has not produced a stored version/decision. |
| Execution campaigns/checkpoints/events | 0 / 0 / 0 | Controlled campaign runtime has not been exercised in this deployment. |
| Attack paths/path events | 0 / 0 | Attack-path graph has no persisted attack-path records. |
| RSI lessons/evidence/usage | 0 / 0 / 0 | Reassessment learning loop is schema/code only here. |
| Detection connectors/queries/runs | 0 / 0 / 0 | Detection validation has no tenant configuration or run history. |
| LLM usage | 28,071 | The engine has substantial model activity. |
| External LLM quota failures | Tasks 20, 29, 30 | NVIDIA endpoint returned HTTP 429 during earlier probes. |

These counts show real activity, but they do not prove a recent successful autonomous campaign. Most records may predate the current source revision.

## 2. Agent topology

| Agent key | Display name | Role | Status |
|---|---|---|---|
| `goals` | Goal Decomposer | Converts an engagement into independently verifiable goals. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `planner` | Planner | Reads graph, goals, constraints and triggers; adds only uncovered intents. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `mainagent` | Main | Human steering, constraints, goals and orchestration. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `worker` | Worker | Executes assigned intents with tools and records findings. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `auto` | Auto | General interactive agent used by auto chat. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `pentest` | Penetration Testing | Domain-oriented active assessment agent. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `reporter` | Report writer | Builds reports from persisted evidence. | IMPLEMENTED BUT NOT FULLY VERIFIED |
| `retester` | Vulnerability Retest | Revalidates findings and remediation evidence. | IMPLEMENTED BUT NOT FULLY VERIFIED |

The planner is deliberately not the executor: its system prompt says it may add intents or judge goals but must not perform the work (`agent/planner.go:418`). The main agent is primarily an operator-steering interface, not the sole intent generator (`agent/mainagent.go:113`).

## 3. End-to-end lifecycle trace

### 3.1 Chat to task

1. A user sends a chat message.
2. The auto agent may call `spawn_task`.
3. `server/server.go:2065` creates the task.
4. `server/goals.go:29` launches it and `server/goals.go:52` starts the task engine.
5. The manager creates exploration state, queues goal decomposition/planning and wakes workers.

**Status:** IMPLEMENTED BUT NOT FULLY VERIFIED. Database tasks, conversations, graph nodes and activity prove that the path has operated. The current audit did not run a fresh model-backed end-to-end task because the configured external provider was quota-limited.

### 3.2 Goal decomposition and planning

- Goals are persisted and can be added, edited, deleted, judged and marked met.
- Planner rounds consume triggers, graph summaries, existing coverage and open goals.
- Planner adds exploration intents and can judge goal completion.
- Graph changes notify/wake the planner (`server/manager.go:1964`, `server/manager.go:1986`, `server/manager.go:2005`).
- Task timeout/quiet mode/wrap-up settings bound planning.

**Status:** IMPLEMENTED BUT NOT FULLY VERIFIED. Graph and coverage data confirm use; strategy versions and decisions remain zero.

### 3.3 Worker execution

- Intents become worker assignments.
- Workers receive task scope, goals, constraints, data envelope and tools.
- Workers execute scans, probes, ingestion, traffic inspection and advanced tools.
- Findings, facts, coverage, evidence and worker traces are persisted.
- Workers can stop on pause/cancel and produce timeout wrap-up output.

**Status:** IMPLEMENTED BUT NOT FULLY VERIFIED. 44 tool runs and 44 findings show real execution, but 13 tool runs failed and no current task is active.

### 3.4 Verification and reporting

- `report_finding` creates structured finding records.
- `verify_finding` runs quoted-proof validation against stored request/response evidence.
- Findings distinguish verification state, report state, evidence version and confidence rationale.
- Reporter agent and report APIs produce Markdown/exportable outputs.
- Evidence is immutable/hash-addressed.

**Status:** PARTIALLY IMPLEMENTED. Evidence and findings work; runtime has ten verified findings but 44 findings remain in `pending` workflow status. LLM verification rejects/not-tests three/four records rather than automatically accepting scanner output.

### 3.5 Remediation and retest

- Fix-plan tool generates remediation advice.
- Remediation records/events/verifications support lifecycle tracking.
- Retest APIs and `retester` agent compare before/after evidence.
- A finding cannot be treated as fixed merely because someone says “fix applied”; durable verification is required.

**Status:** PARTIALLY IMPLEMENTED. One retest exists, but zero remediation records and zero remediation verifications exist. No complete closed-loop remediation run was verified.

## 4. Tool selection and chaining

### Implemented mechanisms

- Typed tool schemas expose operations to agents.
- Tool relevance/query augmentation narrows the catalog by role and task context (`agent/toolcatalog.go:141`, `agent/assembly.go:45`).
- Agents may call multiple tools sequentially.
- Tool output can become graph nodes, findings, coverage or facts.
- Scan ingestion supports Nmap, Nuclei, HTTPx, FFuf, BBOT and SARIF.
- Advanced tools use typed plans rather than arbitrary shell commands.
- HTTP sequences, traffic search and evidence bindings support multi-step web validation.
- LLM profile chains can fail over between provider profiles.

### What is not proven

- There is no audited evidence of one deterministic tool chain completing a multi-domain engagement without operator intervention.
- Planner/worker scheduling is model-driven; it is not a fixed guaranteed workflow.
- The platform does not automatically infer that a successful scanner exit means a valid vulnerability.
- Some important binaries are absent, so model skill selection alone cannot complete cloud/Kubernetes/AD work.

**Status:** IMPLEMENTED BUT NOT FULLY VERIFIED.

## 5. Controlled strategy and campaign execution

Core source:

- Campaign admission: `server/execution.go:101`
- Approval: `server/execution.go:294`
- Main loop: `server/execution.go:377`
- Strategy validation: `strategy/strategy.go:318`
- Strategy decision: `strategy/strategy.go:564`
- Limits: `strategy/executor.go:201`

Controls include:

- `authorize=true` is required to start a campaign.
- Supervised and autonomous modes.
- A pre-existing active strategy is required.
- Paused/terminal tasks cannot start.
- Limits, deduplication, cancellation, events and checkpoints.
- At most one live campaign loop per campaign.
- A 500-cycle hard guard.
- Same advanced-tool admission path used by dashboard and agents.

Critical limitation:

- Execution approvals and operator input hints are **memory-only** (`server/execution.go:51`, `server/execution.go:65`).
- Restart loses pending approvals/hints and interrupted campaigns are parked.
- Current runtime has zero strategy versions, decisions, campaigns, checkpoints or events.

**Status:** CONFIGURED BUT NOT FUNCTIONAL in the current deployment, despite a substantial implementation.

## 6. Safety and scope controls

Runtime defaults:

| Control | Default | Assessment |
|---|---:|---|
| Autonomous planning | On | Enables unattended intent generation. |
| Autonomous execution | On | Enables task/campaign operation, subject to explicit campaign authorization. |
| Intrusive verification | On | Active verification is allowed. |
| Verification level | `intrusive` | More than passive evidence review. |
| Target gate | Off | No mandatory independent ownership gate. |
| LLM target guard | Off | Model request target validation is not mandatory. |
| Global tool throttle | None by default | Per-tool and task limits still exist. |
| Asset allow-list | Optional | Block rules always apply; scanner-in-scope assets may enter without allow-list. |

Scope enforcement:

- `insert_assets` evaluates block rules and configured allow-lists.
- Rejected assets return `insertion forbidden` and are not inserted.
- BBOT `scope_distance` is trusted scanner output.
- Task scope, intercept rules and target pins provide additional controls.

Security consequence: this is intentionally permissive for authorized testing, but it is not safe-by-default for a multi-user or internet-exposed deployment. The operator must configure ownership, scope, egress and approval policy.

## 7. Domain capability reality

| Domain | Autonomous capability | Status | Gap |
|---|---|---|---|
| Internal network | Nmap/Masscan/Naabu skills, assets, findings and traffic. | PARTIALLY IMPLEMENTED | No validated full internal engagement; raw-socket privilege and credentials matter. |
| Web | Strongest area: crawling, nuclei, ffuf, katana, HTTP sequences, XSS/SQLi/SSRF skills. | IMPLEMENTED BUT NOT FULLY VERIFIED | Model quota and active verification reliability. |
| API | Kiterunner, HTTP sequence, GraphQL/API skills and evidence. | IMPLEMENTED BUT NOT FULLY VERIFIED | No OpenAPI-driven authenticated API campaign proof. |
| Cloud | AWS/Azure/GCP procedural skills. | PARTIALLY IMPLEMENTED | `aws`, `az`, `gcloud` missing; no cloud connector. |
| Kubernetes | Extensive K8s skills. | PARTIALLY IMPLEMENTED | `kubectl` missing; no cluster credential/context workflow. |
| AD/Entra | AD, Kerberos, Impacket and Bloodhound skills. | PARTIALLY IMPLEMENTED | Key binaries missing; no native directory connector. |
| Segmentation | Network discovery and graph data. | PARTIALLY IMPLEMENTED | No verified segmentation-path analysis run. |
| Phishing | Skills and documentation. | MISSING | No campaign, mail integration, tracking or approval lifecycle. |
| Insider threat | Generic audit/activity data. | MISSING | No insider-risk detection/forensic workflow. |
| EDR validation | Four adapters plus query/run tables. | CONFIGURED BUT NOT FUNCTIONAL | No connectors configured; no real tenant test. |
| Attack-path proof | Graph builder/API/export. | PARTIALLY IMPLEMENTED | Analytics only; zero attack paths; no traffic or state change. |
| Remediation/retest | Lifecycle and retest agent. | PARTIALLY IMPLEMENTED | Zero remediation records; one retest. |
| Continuous validation | Scheduler, triggers, retest and intel sync. | PARTIALLY IMPLEMENTED | No continuous real-tenant loop proven. |

## 8. Reassessment, learning and adaptation

Implemented:

- Coverage ledger/history.
- RSI lesson tables and evidence/usage tracking.
- Graph-triggered replanning.
- Strategy validation and decisions.
- CVE/KEV/EPSS/Exploit-DB synchronization and asset matching.
- Scheduler interval/finding/goal/tool/task triggers.

Observed:

- Coverage has 289 records.
- RSI tables are empty.
- Strategy tables are empty.
- CVE datasets are populated: 433,502 NVD CVEs, 414,215 EPSS rows, 1,808 KEV rows and 47,776 Exploit-DB rows.

Assessment: the data needed for intelligent replanning exists, but a learned adaptation loop has not been demonstrated. CVE synchronization is intelligence enrichment, not vulnerability proof.

## 9. Advanced tool runtime evidence

| Module | Completed | Failed | Cancelled |
|---|---:|---:|---:|
| SecLists | 15 | 3 | 0 |
| Nuclei templates | 7 | 10 | 1 |
| testssl | 5 | 0 | 0 |
| Masscan | 1 | 0 | 0 |
| JWT Tool | 1 | 0 | 0 |
| OSV Scanner | 1 | 0 | 0 |

The 44 runs show that advanced tools are genuinely dispatched, not just decorative. They also show a 31.8% failed share among concluded runs (13/43), concentrated in Nuclei and SecLists. Error causes were not retained as a clean reproducible test matrix in this audit, so the failure rate should be treated as observed operational history, not a current deterministic defect rate.

## 10. Autonomous feature status ledger

| Feature | Status |
|---|---|
| Chat-to-task creation | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Goal decomposition | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Planner wake/replan | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Worker execution | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Main-agent steering | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Tool selection/chaining | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Task graph/intents/coverage | IMPLEMENTED & VERIFIED |
| Scope/asset insertion gate | IMPLEMENTED & VERIFIED |
| Intrusive finding verification | PARTIALLY IMPLEMENTED |
| Reporting | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Remediation lifecycle | PARTIALLY IMPLEMENTED |
| Retesting | PARTIALLY IMPLEMENTED |
| Controlled campaigns | CONFIGURED BUT NOT FUNCTIONAL |
| Strategy persistence/decisions | CONFIGURED BUT NOT FUNCTIONAL |
| Persistent approvals | MISSING |
| Reassessment learning | CONFIGURED BUT NOT FUNCTIONAL |
| Attack-path analytics | PARTIALLY IMPLEMENTED |
| EDR validation | CONFIGURED BUT NOT FUNCTIONAL |
| Cloud-native autonomous assessment | PARTIALLY IMPLEMENTED |
| Kubernetes autonomous assessment | PARTIALLY IMPLEMENTED |
| AD/Entra autonomous assessment | PARTIALLY IMPLEMENTED |
| Phishing/insider-threat autonomy | MISSING |

## 11. Final assessment

The platform is more than a chatbot wrapper: it has durable tasks, graph state, planner/worker roles, typed tools, evidence, findings and execution history. However, it has not demonstrated the complete promise of a closed-loop autonomous penetration-testing platform in this deployment. The most important gaps are zero campaign execution, permissive default scope gates, incomplete verification/remediation closure, missing domain CLIs/connectors, provider quota sensitivity and memory-only campaign approvals.
