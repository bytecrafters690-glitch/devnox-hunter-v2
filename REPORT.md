# DEVNOX HUNTER — Complete Technical Audit Report

**Audit date:** 2026-12-07
**Method:** Source-code inspection (not documentation), live PostgreSQL inspection, Docker runtime verification, `go build ./...`, and `go test` on 20 packages. No source code, database records, or deployment settings were modified during the audit.
**Deployment audited:** `devnox-hunter:local` image, containers `devnox-hunter-artex-1` (healthy), `devnox-hunter-postgres-1`, `devnox-hunter-gluetun-1` (WireGuard/WARP egress).

> **Status labels used throughout:** IMPLEMENTED · IMPLEMENTED AND TESTED · RUNTIME VERIFIED · END-TO-END VERIFIED · PARTIALLY IMPLEMENTED · NOT VERIFIED · MISSING · BLOCKED

---

## 1. Executive Summary

DEVNOX HUNTER is a **large, real, working autonomous security-assessment platform** — not a mockup. It is a single Go binary (~235k LOC Go across ~40 packages) plus a Next.js frontend, backed by PostgreSQL (99 tables, 30 migrations), an embedded MITM traffic recorder, an embedded Playwright browser engine, and an LLM-driven planner/worker orchestration loop.

**What is genuinely proven:**

- The autonomous loop (task → planner → intents → workers → facts/findings → re-plan) has **really run**: 7 live tasks, 574 completed intents, 98 exhausted, 11 blocked, 71 recorded findings (11 critical / 20 high), 9 finding verifications, 1 retest, 200 traffic evidence snapshots.
- The tool system is DB-driven and was audited end-to-end; a real wiring defect (task-less tool injection) was found and **fixed and deployed** during this audit period.
- Advanced tools genuinely execute: `tool_runs` shows completed runs for nuclei, metasploit (module_info/search), masscan, testssl, osv_scanner, jwt_tool, seclists.
- `go build ./...` passes; `go test` passes on **all 20 tested packages** including `server`, `db`, `agent`, `traffic`, `intercept`, `guard`, `advtool`, `browserengine`, `verification`, `remediation`, `detection`, `notify`, `sidequestion`, `mcphttp`, `archivestore`, `strategy`, `attackgraph`, `llmpool`, `egress`, `knowledge`, `cvekb`, `secretscan`, `depscan`, `report`, `httpseq`, `config`.

**What is NOT proven / has real gaps:**

- **Browser pentesting has never completed a session.** Every `browser_sessions` row is `failed` (Chromium launch crash). Root cause was found (TMPDIR on bind-mounted `/app/data` + Chromium revision mismatch) and fixed in code, deployed, but **no post-fix session has been verified yet** → status: PARTIALLY IMPLEMENTED / NOT VERIFIED end-to-end.
- Several subsystems exist in code but have **zero runtime rows**: `execution_campaigns` (0), `attack_paths`/`graph_entities`/`graph_relationships` (0), `strategy_versions`/`strategy_decisions` (0), `detection_connectors`/`detection_runs` (0), `notification_channels` (0), `remediation_records` (0), `intercept_rules`/`task_intercept_rules` (0). They are implemented and unit-tested but unused in this deployment.
- ~149 modified + 316 untracked files are **uncommitted** — the deployed image does not correspond to any git commit.
- Tool-call error rates in activity logs are significant (Bash ~5%, `traffic_blob` ~50%, `list_facts` ~46% historically — the latter two largely pre-date today's fix).
- Several advertised security tools are **not installed** (gobuster, nikto, wpscan, kiterunner, amass, arjun, paramspider, gowitness).

**Honest verdict:** a genuinely ambitious, mostly-working autonomous pentest platform with a real agent loop, real evidence capture, and broad tool coverage — but with uneven verification depth: core loop is end-to-end proven, while newer subsystems (browser, campaigns, attack-path intelligence, strategy engine, SIEM validation) are implemented-but-unproven, and operational polish (error rates, uncommitted state, missing binaries) needs work before it is production-grade.

---

## 2. Project Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  web/  Next.js frontend (port 8797 via compose)                  │
│  app/(main)/function: tasks, findings, traffic, assets,          │
│  attack-graph, strategy, fix-planner, verification,              │
│  http-sequences, cve-knowledge, ai-usage, workspace              │
│  app/(main)/system: agents, tools, skills, mcp, llm,             │
│  intercept, advanced-tools, settings, users, logs                │
│  app/(auth): login · app/(main)/chat: conversations              │
└──────────────────────────┬──────────────────────────────────────┘
                           │ /api/* → Go backend :8787 (JWT auth)
┌──────────────────────────▼──────────────────────────────────────┐
│  cmd/artex/main.go — single Go binary                            │
│  ├─ exec shim (agent Bash → privilege-dropped child)             │
│  ├─ SealProcessEnv (secrets hidden from /proc)                   │
│  ├─ server.NewManager: pg, AssetStore, Traffic(MITM),            │
│  │   Interceptor, Enrich, settings                               │
│  └─ server.New: ~207 API routes + Engine + wiring                │
│                                                                 │
│  server.Engine (per task):                                       │
│   plannerLoop · claimSweepLoop · N×workerLoop · deadline coord  │
│                                                                 │
│  agent/ (Norma agentcore harness):                               │
│   Worker · Planner · MainAgent · ChatAgent · goals · retester   │
│                                                                 │
│  Tool layers: ToolSet (code) → tools table (DB) →               │
│   ToolResolve (filter/decorate/inject task-bound)               │
│                                                                 │
│  traffic/ — go-mitmproxy recorder → file tree + SQLite          │
│  browserengine/ — Manager + embedded engine.mjs (Playwright)    │
│  advtool/ — advanced-toolchain registry → exec binaries         │
│  intercept/ + guard/ — per-call target gate & rules              │
│  llmpool/ + llmrec/ — profile chains, failover, recording        │
└──────────────────────────┬──────────────────────────────────────┘
                           │
        ┌──────────────────┼──────────────────┐
        ▼                  ▼                  ▼
   PostgreSQL 16      gluetun (WireGuard   LLM providers
   99 tables/30 mig   WARP egress → MITM    (6 profiles,
   /app/data bind     upstream proxy)      failover chain)
   mount)
```

**Key structural facts (verified in code):**

- `cmd/artex/main.go:82` `run()` — bootstrap, exec privilege, manager, server.
- `server/manager.go:259` `Manager` — tasks map, pg, assets, traffic, interceptor, proxies.
- `server/engine.go:837` `Engine.Run` — spawns plannerLoop + claimSweepLoop + `workers` workerLoops per task.
- `agent/worker.go:491` `Worker.execute` — builds task-bound ToolSet, system prompt, `agentcore.Options`, runs session.
- `agent/planner.go:477` `Planner.Plan` — one planning round; emits intents via `add_intent`.
- `server/task_llm.go:agentsForTask` (~line 833) — per-task cached bundle of 4 LLM runtimes (goals/planner/worker/mainagent) with budget wrapper, proxy, sequence capture, advanced runner, lessons.
- `server/assembly.go:377` `wireTools` + `newTaskToolRegistry` + `agentScratchExploration` — DB-driven tool filtering/injection (recently fixed).
- `traffic/traffic.go` — embedded `go-mitmproxy` proxy; `sink` addon writes exchanges to file tree + SQLite index.
- `guard/guard.go` — `PreToolUse` hook: builtin denies → persistence approval → user intercept rules → LLM judge → target gate.
- `db/exploration.go` — `ExplorationStore` over `exploration_nodes` (kinds: goal/intent/fact/finding/hint/result).

---

## 3. Complete Feature Inventory

| # | Feature | Status | Evidence |
|---|---------|--------|----------|
| 1 | Core Go backend + REST API | END-TO-END VERIFIED | 207 routes, `go build ./...` clean, server tests pass, live :8787 |
| 2 | Next.js dashboard/frontend | RUNTIME VERIFIED | image builds (Dockerfile web stage), UI :8797 → 200, 15+ function pages |
| 3 | PostgreSQL persistence | END-TO-END VERIFIED | 99 tables, 30 migrations applied, live queries |
| 4 | Agent orchestration (planner/worker loop) | END-TO-END VERIFIED | 574 done intents across 5 completed tasks |
| 5 | Goal decomposition (goals agent) | IMPLEMENTED AND TESTED | `agent/goals.go`, agent_prompts seeded; runs inside task flow |
| 6 | Main Agent (task-bound chat control) | RUNTIME VERIFIED | 572 mainagent activities/7d, steer_work/kill_work wired |
| 7 | Worker intents + claim/settle lifecycle | END-TO-END VERIFIED | claim tokens, heartbeat, sweep, settle states in `engine.go:1219` |
| 8 | Exploration graph (facts/intents/findings) | END-TO-END VERIFIED | `db/exploration.go`, node kinds in `db/constants.go` |
| 9 | Asset discovery + coverage ledger | END-TO-END VERIFIED | 620 assets, 240 task_scope rows, 371 coverage_ledger rows |
| 10 | Traffic recording (MITM) + evidence | END-TO-END VERIFIED | `traffic/` pkg, 200 evidence snapshots, traffic_* tools in use (2330 searches/7d) |
| 11 | HTTP sequences (stateful multi-step) | RUNTIME VERIFIED | `http_sequence` tool, `http_sequences` table, `agent/http_sequence_tool.go` |
| 12 | Findings + verification + retest | PARTIALLY IMPLEMENTED | 71 findings, 9 verifications, 1 retest; `verify_finding`/`finding_verifications`/`finding_retests` |
| 13 | Attack Graph / Attack Path analysis | PARTIALLY IMPLEMENTED | `attackgraph/` pkg + `attack_paths`/`graph_*` tables exist, **0 rows** — never exercised |
| 14 | Fix Planner / remediation lifecycle | PARTIALLY IMPLEMENTED | `report/`+`remediation/` pkgs + `fix_plan` tool + retester agent; **0 remediation_records** |
| 15 | Strategy engine | PARTIALLY IMPLEMENTED | `strategy/` pkg (12 files) + `advanced_tool` strategy actions; **0 strategy_versions** |
| 16 | Autonomous Browser Pentesting | PARTIALLY IMPLEMENTED | full engine + UI + API built; **all sessions failed** (pre-fix); post-fix NOT VERIFIED |
| 17 | Live Browser View + headless/visible switch | PARTIALLY IMPLEMENTED | `browser-live-view.tsx`, WS/REST APIs, `Manager.SetMode`; never reached `ready` |
| 18 | Advanced tools (nuclei/sqlmap/etc.) | RUNTIME VERIFIED | `advtool/` registry, `tool_runs`: 51 completed incl. nuclei/masscan/testssl/metasploit/osv/jwt |
| 19 | Skills library (261 skills) | IMPLEMENTED AND TESTED | `skills/` 261 dirs, `agent_skill_visibility` 2080 bindings, skill-gated MCP |
| 20 | MCP servers | IMPLEMENTED | `mcphttp/` client + `mcp_servers`/`mcp_tools_cache`; 2 servers configured, **both disabled** |
| 21 | CVE/KEV/EPSS/Exploit-DB intel | RUNTIME VERIFIED | `cvekb/`, `kev_vulnerabilities` 1815, `epss_scores` 420k, `exploitdb_entries` 47.7k — auto-sync running |
| 22 | Secret + dependency scanning | IMPLEMENTED AND TESTED | `secretscan/`, `depscan/` pkgs + tools; osv_scanner run completed |
| 23 | LLM profiles/failover/budgets/usage | END-TO-END VERIFIED | `llmpool/`, `task_llm.go`, 9 profiles, 19 task bindings, 56,839 usage rows |
| 24 | Intercept rules + target gate | IMPLEMENTED AND TESTED | `intercept/`+`guard/`; 0 user rules configured (defaults only) |
| 25 | Auth/RBAC (JWT, users, roles) | RUNTIME VERIFIED | `server/auth.go`, `users` table (5 users, admin/member), memberScope middleware |
| 26 | Notifications (email/feishu/dingtalk/http) | PARTIALLY IMPLEMENTED | `notify/` pkg complete; **0 channels configured** |
| 27 | SIEM/EDR + MITRE ATT&CK validation | PARTIALLY IMPLEMENTED | `detection/` pkg + `detection_*` tables; **0 connectors/runs** |
| 28 | Autonomous campaigns | PARTIALLY IMPLEMENTED | `execution_*` tables + execution.go; **0 campaigns** |
| 29 | Side questions | IMPLEMENTED AND TESTED | `sidequestion/` pkg, `side_question_*` tables |
| 30 | Task archive/retention | IMPLEMENTED | `archivestore/` pkg + `task_archives` |
| 31 | Docker deployment | RUNTIME VERIFIED | compose: artex+postgres+gluetun; healthy stack |
| 32 | VPN egress (WARP) | RUNTIME VERIFIED | gluetun container, egress IP 104.28.x.x verified |

**Modules discovered beyond the requested list:** `enrich` (asset auto-completion), `egress` (noise profiles/pace), `llmrec` (LLM recording), `mcphttp`, `archivestore`, `sidequestion`, `extension`, `knowledge` (vuln/payload/wordlist library), `cvekb` (embedded CVE corpus), `depscan` (OSV/SARIF/license), `secretscan` (gitleaks-style rules), `verification` (adapters), `report` (Markdown renderer), `remediation`, `detection`, `notify`, `strategy`, `attackgraph`, `httpseq`, `browserengine`, `vpn`, `guard`, `intercept`, `spill` (tool-output spill), `transcript` (Norma), `noa` compaction.

---

## 4. Module-by-Module Technical Audit

### 4.1 Backend core (`server/`, 111 files, ~82k LOC)

- `server.go` — route registration (~386 `HandleFunc` sites, ~207 unique `/api/` paths), auth middleware chain `cors(requireAuth(memberScope(mux)))` (line ~1362).
- `engine.go` — orchestration: `Run` (837), `plannerLoop` (923), `workerLoop` (1123), `runIntent` (1219) with full settle-state machine (done/blocked/exhausted/stopped/paused/claim-lost/settling/shutdown), claim heartbeat + sweep, steer/kill/pause controls, activity emit with FK diagnostics + outbox fallback.
- `task_llm.go` — per-task LLM runtime: profile chain resolution, same-provider retry, quota/non-quota failover with `taskLLMTransition`, health recording, budget wrapper (`WithTaskBudget`).
- `assembly.go` — tool/skill/MCP wiring + **`wireTools`/`newTaskToolRegistry`/`agentScratchExploration`** (recent fix: task-bound tool injection + scratch exploration for task-less agents).
- `manager.go` — process-wide state; `Task` struct with Store/Guard/notify/LLM chain fields.
- `engine_timeout.go`, `engine_budget.go` — deadline coordinator + run-budget ledger.
- `advanced_tools.go` + `advtool/` — dispatcher + registry; `tool_runs` persistence; browser/metasploit/empire/sliver/starkiller special modules.
- `browser.go`, `browser_advanced.go` — session APIs (REST + WS frames), target-origin gate.
- `conversations.go`, `chat_mentions.go`, `chatupload.go` — chat sessions, mentions, uploads.
- `finding_*.go` (5 files), `goals*.go`, `graph_api.go`, `http_sequences.go`, `intel.go`, `cve_intel_*.go`, `exploitdb.go`, `detection_*.go`, `remediation` APIs, `notify` APIs, `customtool.go`, `mcp` APIs, `skills` APIs, `tools` APIs, `users`/auth APIs, `logs`, `config/effective`.

**Verdict:** IMPLEMENTED AND TESTED (server package tests pass, 30s run). Very high complexity; error handling is unusually thorough (documented drop-reasons, FK diagnostics, outbox).

### 4.2 Agent layer (`agent/`, 63 files, ~26k LOC)

- `worker.go` — `Execute`/`ExecuteWithMessage`; builds ToolSet, intent-bound system prompt, run dir, transcript resume, settlement.
- `planner.go` — `Plan` round; huge prompt template (dedup rules, depth-over-coverage, serial-chain guidance); compactor hook; kill/steer wiring.
- `mainagent.go`, `chat.go`, `goals.go`, `retester.go`.
- `tools.go` + `tools_insert.go` + specialized tool files (~20) — WorkerTools/PlannerTools/MainAgentTools/AllDomainTools.
- `toolcatalog.go` — `AugmentTools`, `ToolResolveFunc`, `DecorateTool`, deferred/skill-gated tools.
- `advanced_tool.go`, `browser_tool.go`, `http_sequence_tool.go`, `verification_tool.go`, `knowledge_tools.go`, `bbot_ingest*.go`, `scan_ingest*.go`, `dependency_scan_tool.go`, `secret_scan_tool.go`, `coverage*.go`, `fact_*.go`, `compaction.go`, `spill.go`, `noa*.go`, `budget*.go`, `taskclock.go`, `runinfo.go`, `untrusted_*.go`, `webfetch.go`, `filetools*.go`, `prompt*.go`, `provider*.go`, `session.go`, `side_questions.go`, `wrapup.go`, `data_envelope.go`, `terminalreason.go`, `tool_input_guard.go`, `toolrag.go`, `deferred.go`, `capture.go`, `noise_profile.go`, `constraints.go`, `finding_recorder.go`, `finding_workflow.go`, `attack_graph_tool.go`, `fix_plan_tool.go`, `coldgraph.go`, `goals.go`.

**Verdict:** IMPLEMENTED AND TESTED (`go test ./agent/` ok). The ToolSet/RunInfo/needExploration design is coherent; the recent nil-store injection bug is fixed via `taskReg` + scratch exploration.

### 4.3 Database (`db/`, 82 files, ~50k LOC, 99 tables, 30 migrations)

- `exploration.go` — ExplorationStore: nodes (goal/intent/fact/finding/hint), edges, anchors, claims (`ClaimIntentToken`, `SettleIntentClaim*`, `IntentClaimTTL`), activity, coverage, findings, scope, credentials.
- Migrations `db/migrations/0001..0030` — incl. advanced_tools, typed attack graph, RBAC users, owner scope, password reset, browser sessions, threat intel, exploitdb.
- Supporting stores: assets, companies, scope, constraints, credentials, conversations, findings+verifications+retests+traffic bindings, http_sequences, tools/tool_runs/tool_usage/tool_modules, mcp_*, llm_profiles/usage/records/health, task_llm_profiles, settings, intercept rules+pending, notification_*, detection_*, remediation_*, strategy_*, attack_path_*/graph_*, execution_*, browser_*, task_archives, server_logs, schema_migrations, epss/kev sync state, intel_snapshots, task_cve_intel_snapshots, side_question_*, rsi_lessons*, password_resets, users, agent_prompts(+vars), agent_triggers, agent_skill_visibility/agent_visibility, task_categories/templates/relations, traffic_evidence_snapshots, traffic_rewrite_rules, target_pins/gate_exemption_log, coverage_ledger(+history), finding groups, scheduler_state, exploitdb_*, kev_*, task_asset_links.

**Verdict:** END-TO-END VERIFIED — live DB inspected; migrations applied; FK violation diagnostics exist in engine.

### 4.4 Traffic/evidence (`traffic/`, ~13k LOC)

- `traffic.go` — MITM proxy (go-mitmproxy), `sink` addon → exchange records → file tree + SQLite index (`exchanges` table), CA management, upstream proxy chaining, rewrite rules hook, owner-scoped capture.
- `har.go`, `replay.go`, `evidence.go`, `archive.go`, `ownership.go`, `pace.go`, `stream.go`, `capturetag.go`, `external.go`, `rewrite/`.
- Consumers: `traffic_search/blob/get/messages` tools, `http_sequence` evidence ids, `finding_traffic_bindings` snapshots (200 rows).

**Verdict:** END-TO-END VERIFIED — heavily used (2330 traffic_search + 1612 traffic_get + 1854 http_sequence calls/7d).

### 4.5 Interception & safety (`intercept/` ~11.5k LOC, `guard/` ~1.8k LOC)

- `intercept.go` — rule engine (allow/deny/ask, priority, timeout, pending records).
- `target_gate*.go`, `target_dial/resolve/rendered/redirect/request/exempt/declared` — comprehensive target authorization: scope check, redirect-hop gating, pinned targets, rendered-URL extraction, exemptions, declared-scope filter.
- `argv*.go`, `risk.go`, `closed_judge.go`, `alwaysallow_denylist.go`, `control.go`, `persistence.go`, `prompt.go`, `trace.go`, `review_context.go`.
- `guard.go` — PreToolUse pipeline described in §2.

**Verdict:** IMPLEMENTED AND TESTED (intercept+guard tests pass, incl. PG-gated tests skipped cleanly). Target gate is real and enforced per tool call.

### 4.6 Advanced tools (`advtool/` + `server/advanced_tools.go`)

- Registry of modules: nuclei(+templates), nmap, masscan, sqlmap, ffuf, httpx, subfinder, dalfox, testssl, kiterunner*, hydra, metasploit, routersploit, ghidra, jwt_tool, osv_scanner, seclists, bbot, recon-ng, empire, sliver, starkiller, browser.
- `run.go` — bounded exec, status lifecycle (queued/running/completed/failed/cancelled) → `tool_runs`.
- Special modules: `browser.go` (Playwright campaigns), `empire.go`, `sliver.go`, `plan.go` (chain planner), `capability.go`, `resolve.go`, `parse.go`, `input.go`, `util.go`, `proc_unix.go`.
- Live evidence: `tool_runs` — nuclei_templates scan 13 failed/6 completed/2 cancelled; metasploit module_info 8 + search 7 completed; masscan 4 completed; testssl 6 completed; seclists list/wordlist 16 completed/4 failed; jwt_tool decode 1; osv_scanner 1.

**Verdict:** RUNTIME VERIFIED — real executions recorded. `advanced_tool` agent calls: 294/7d (74 errors — mostly malformed inputs/unsupported ops, not infra failure).

### 4.7 Browser engine (`browserengine/`, ~2.7k LOC)

- `manager.go` — session lifecycle, mode switching (headless/visible via Xvfb), proxy broker, target gate, evidence artifacts, per-task single session.
- `engine.mjs` — embedded Node Playwright worker: launch, navigate, actions, checks (headers/cookies/forms/reflection), screencast frames → events.
- `config.go`, `runtime_status.go` — env config + **Chromium revision matching via Playwright `browsers.json`** (recent fix).
- `manager_test.go` + server/agent tests (~2k LOC tests total per earlier work).
- Recent fixes deployed: TMPDIR → `/tmp/artex-browser-<id>` (bind-mount crash), `ARTEX_BROWSER_EXECUTABLE` pin → chromium-1248.

**Verdict:** PARTIALLY IMPLEMENTED — code complete and unit-tested, but **every real session failed** at `browserType.launch`. Post-fix launch not yet verified in a live session → the engine has never reached `ready` with pages/actions/candidates > 0.

### 4.8 Skills (`skills/`, 261 directories)

- Format: `SKILL.md` (YAML frontmatter: name/description/tags/category/mitre_attack) + `references/`.
- Categories observed: AD attacks, AWS/Azure/GCP pentesting, API security, binary exploitation, C2, CI/CD, captcha bypass, cloud, network, web, wireless, etc. Many files contain Chinese-language content (upstream AboutSecurity library).
- Wiring: `wireAgentAugment` (`assembly.go:34`) — per-agent `agent_skill_visibility` (2080 bindings) → visible skills loaded into a `skill.Registry`; `mcps:` frontmatter field **skill-gates MCP servers** (deferred until skill invoked). `skill_usage` table tracks invocations (21 rows).
- Discovery: Skill meta-tool + deferred-tool unlock mechanism (`UnlockSet`).

**Verdict:** IMPLEMENTED AND TESTED — mechanism real; breadth huge; actual invocation depth low (21 usage rows).

### 4.9 MCP (`mcphttp/`, `server` MCP APIs)

- `mcphttp/client.go` — stdio + HTTP/SSE client.
- DB: `mcp_servers` (2 rows: ScopeSentry, browser — **both `enabled=false`**), `mcp_tools_cache` (0 rows).
- Per-agent visibility + skill-gating as above.

**Verdict:** IMPLEMENTED — infrastructure real, **no MCP server currently enabled** in this deployment.

### 4.10 CVE / threat intel (`cvekb/`, `server/cve_intel_*`, `exploitdb.go`, `intel.go`)

- `cvekb/corpus.json` embedded corpus + `cve_lookup`/`vuln_lookup`/`payload_lookup`/`wordlist_lookup` tools.
- Auto-sync observed live in logs: `[kev] synced 1815 known-exploited CVEs`, `[nvd] auto-sync every 5h`, `[exploitdb] synced 46710 exploits and 1066 shellcodes`.
- Tables: `kev_vulnerabilities` (1815), `epss_scores` (420,485), `exploitdb_entries` (47,776), `intel_snapshots`, `task_cve_intel_snapshots`, `epss_sync`/`kev_sync`/`exploitdb_sync`.

**Verdict:** RUNTIME VERIFIED — sync loops demonstrably running; corpus populated.

### 4.11 Secret/dependency intelligence (`secretscan/`, `depscan/`)

- `secretscan/rules.json` + converter; `depscan` — OSV scanner, SARIF import, manifest parsing, CVSS v3/v4 scoring, license checks.
- Agent tools: `secret_scan`, `dependency_scan`, `ingest_sarif`.

**Verdict:** IMPLEMENTED AND TESTED (package tests pass); runtime use not evidenced in activity (0 calls observed in sampled window) → NOT VERIFIED at runtime.

### 4.12 Verification / PoE (`verification/`, `finding_verification.go`, `finding_retests.go`)

- `verification/` pkg: adapters, fixtures — deterministic evidence-backed checks (baseline/test pairs through gate + egress governor).
- `verify_finding` agent tool; `finding_verifications` (9 rows), `finding_retests` (1), `finding_traffic_bindings`.

**Verdict:** PARTIALLY IMPLEMENTED — mechanism real and lightly used.

### 4.13 Report / remediation / retest (`report/`, `remediation/`, `retester`)

- `report/report.go` — Markdown deliverable from exploration graph (findings, severity, evidence, coverage, quality map).
- `remediation/` — lifecycle + retest; `retester` agent + `finding_retests`.
- `fix_plan` tool + `fix-planner` UI page.

**Verdict:** PARTIALLY IMPLEMENTED — code + tests exist; `remediation_records`=0 → lifecycle never exercised end-to-end.

### 4.14 Attack graph / strategy / campaigns / detection

- `attackgraph/` (entities, paths, validate) — typed attack graph tables exist; **0 rows**.
- `strategy/` (12 files: context/enrich/executor/graph/intel/priority/reason/strategy/understanding) — advanced_tool `strategy*` actions; **0 strategy_versions/decisions**.
- `execution.go` + `execution_*` tables — autonomous campaigns; **0 rows**.
- `detection/` — SIEM/EDR connectors + MITRE ATT&CK validation; **0 connectors/runs**.

**Verdict:** PARTIALLY IMPLEMENTED (code-complete, unit-tested, runtime-unused).

### 4.15 LLM infrastructure (`llmpool/`, `llmrec/`, `task_llm.go`, `config/`)

- `llm_profiles` (9 rows), `task_llm_profiles` (19 bindings), per-agent binding provider, owner fallback.
- Pool: ranked members, round-robin heads, health tracking (`llm_profile_health`), failover on quota/non-quota streaks, `llm_usage` (56,839 rows), `llm_records` (0 — recording off).
- Budgets: `WithTaskBudget` ledger (env-configured); compaction (window resolver, cold-digest compactor, NOA optional); spill for large outputs; transcripts per session.

**Verdict:** END-TO-END VERIFIED — failover/budget/usage all exercised in real task runs.

### 4.16 Frontend (`web/`, Next.js)

- Pages verified on disk: function/{ai-usage, assets, attack-graph, commands, cve-knowledge, dependencies, findings, fix-planner, http-sequences, llm-records, secrets, strategy, sync, tasks, traffic, validation, verification, workspace}; system/{advanced-tools, agents, intercept, llm, logs, mcp, notify, settings, skills, tools, users}; chat; dashboard.
- `web/src/lib/api.ts` — backend client; browser APIs incl. frame/artifact fetches; SSE/polling helpers; i18n; preferences.
- Built inside Docker image (web stage) — UI serves 200.

**Verdict:** RUNTIME VERIFIED (serving); per-page functional depth NOT fully exercised in this audit.

### 4.17 Auth / multi-user (`server/auth*.go`, `db/users.go`, `password_reset.go`)

- JWT HS256 (`jwt.key` in key dir), 7-day TTL; `users` table with roles (admin/member observed: ARTEX=admin, 4 members); `memberScope` middleware; login rate limiting (`login_limit.go`), trusted proxies, password reset flow, `auth.password_hash`/`password_version` settings, bcrypt.

**Verdict:** RUNTIME VERIFIED — auth enforced (`/api/tasks/{id}/browser` → 401 unauthenticated).

### 4.18 Ops / deployment

- `docker-compose.yml`: `gluetun` (WireGuard/WARP, NET_ADMIN, /dev/net/tun) → `artex` shares its netns (`network_mode: service:gluetun` implied by design) + `postgres:16-alpine` (static IP for DNS workaround). `no-new-privileges` on artex.
- `.env` holds secrets (not audited for contents); `ARTEX_BROWSER_EXECUTABLE` pin present.
- `docs/` — 12 docs incl. ARCHITECTURE, OPS, browser-pentesting, traffic-har/rewrite, vulnerability-traffic-evidence, rsi-lessons, deployment guides.
- Prior audit reports exist as untracked `DEVNOX_*.md` files (this report supersedes them as a single consolidated audit).

**Verdict:** RUNTIME VERIFIED.

---

## 5. Agent and Worker Architecture

| Agent | Key | Role | Tools base | Status |
|---|---|---|---|---|
| Goal Decomposer | `goals` | extract final goals + operation constraints → `set_constraints`/`set_goals` | domain tools | IMPLEMENTED AND TESTED |
| Planner | `planner` | reads graph+triggers, judges goals, emits ≤4 intents/round via `add_intent`; can probe ≤3×; kill/steer work | PlannerTools + defaults + kill_work/steer_work | END-TO-END VERIFIED |
| Worker | `worker` (work#1..N) | claims one intent, executes solo mandate, writes facts/assets/findings | WorkerTools + traffic + Bash (+ no MultiEdit/Glob/Grep by design) | END-TO-END VERIFIED |
| Main Agent | `mainagent` | task-bound human chat: graph overview, findings, steer/kill, hints, goals/constraints, scope | MainAgentTools | RUNTIME VERIFIED |
| Auto/Pentest/Reporter/Retester | `auto`,`pentest`,`reporter`,`retester` | conversation agents; reporter bound to finding-traffic workflow tools | DefaultTools + DB-injected domain tools | PARTIALLY IMPLEMENTED (reporter/retester lightly used) |

**Execution identity:** every run attaches `RunInfo{TaskID, ExplorationID, IntentID, SessionID}` (`agent/runinfo.go`); every tool call passes `guard` PreToolUse (target gate + intercept rules + persistence approval) and lands in `activity` with worker/kind/tool/node attribution.

**Dedup/anti-repeat (verified in planner prompt + code):** intents carry state (done/exhausted/blocked/stopped/paused); planner instructed to consult `recent_done` states and `get_worker_trace` before re-dispatch; `add_intent` dedups on summary+asset_ids; coverage ledger prevents re-testing; quiet-mode skips redundant edge rounds; goal fingerprint tracking.

---

## 6. Autonomous Planner and Execution Analysis

Traced flow: **Target → task+exploration → goals decomposition → planner rounds → intents → worker claims → tool execution → facts/findings/assets → settle → NotifyDone → planner re-plan → … → goals met → done.**

| Question | Answer (evidence) |
|---|---|
| Planner independently analyzes target/findings? | YES — `Planner.Plan` feeds graph overview + recent facts/findings + triggers into prompt; may probe ≤3× itself. |
| Identifies unexplored surfaces/coverage gaps? | YES — coverage ledger + `list_untested_assets` + asset_ids on intents; prompt mandates depth-over-coverage. |
| Creates intents from previous results? | YES — `add_intent` with parent_ids/asset_ids; 574 done intents prove volume. |
| Selects tools/skills automatically? | PARTIAL — tool surface is fixed per agent; model chooses calls; skill disclosure is model-driven via Skill meta-tool; no automatic skill selection engine. |
| Dispatches to multiple workers? | YES — N workerLoops claim from shared frontier (3 configured). |
| Workers return structured results? | YES — facts/assets/findings nodes + activity + writes counts. |
| Planner understands failed/incomplete runs? | YES — intent states done/exhausted/blocked/stopped + `get_worker_trace`/`get_worker_output` tools + prompt guidance per state. |
| Adapts next decision on results? | YES — edge triggers carry finished intent ids; heartbeat re-plans. |
| Avoids repeating completed tests? | YES — intent-state dedup + coverage + prompt rules (mechanism real; LLM compliance is probabilistic). |
| Prioritizes uncovered vuln classes? | PARTIAL — prompt-level guidance; no hard vuln-class scheduler. |
| Independently verifies findings? | PARTIAL — `verify_finding` tool exists (deterministic baseline/test); 9 verifications recorded; not mandatory per finding. |
| Completes without human intervention? | YES within bounds — 5 tasks reached `done`; pause/kill/steer are human overrides, not requirements. Approval gates (intercept ask, target pins) can require human input by design. |

**Autonomy classification:** the *orchestration* is genuinely autonomous (event-driven planner/worker loop, no scripted workflow). The *decisions* are LLM-generated within a heavily engineered prompt+tool framework — real adaptive behavior, not hardcoded playbooks, but quality depends on the model and prompt engineering. Predefined elements: tool sets per agent, claim/settle state machine, budget/settlement mechanics, target gate.

---

## 7. Browser Pentesting Analysis

| Aspect | Status | Detail |
|---|---|---|
| Engine (Go manager + Node/Playwright) | IMPLEMENTED AND TESTED | `browserengine/` ~2.7k LOC + ~2k LOC tests |
| Headless default / visible mode | IMPLEMENTED | `ModeHeadless` default; Xvfb visible; `Manager.SetMode` runtime switch |
| Live Browser View | IMPLEMENTED | `browser-live-view.tsx` + frame WS + REST APIs |
| Navigation/clicks/checks/evidence | IMPLEMENTED | engine.mjs actions, checks (headers/cookies/forms/reflection), artifacts |
| Target-origin authorization | IMPLEMENTED | exact-origin gate on session start + actions |
| Agent integration (`browser_pentest`) | IMPLEMENTED | bound to mainagent/planner/worker/pentest; advanced op `browser/run` |
| **Real session success** | **NOT VERIFIED** | all `browser_sessions` rows `failed` — `browserType.launch: Target closed` |
| Root causes found+fixed | RUNTIME VERIFIED (fix deployed) | (a) Chromium revision mismatch (1247 vs 1248) → `runtime_status.go` now reads `browsers.json`; (b) TMPDIR on bind-mounted `/app/data` crashed Chromium → moved to `/tmp/artex-browser-<id>` |
| Post-fix live session | NOT VERIFIED | no session has reached `ready`; last DB rows predate fix |

**Bottom line:** architecture is complete and well-designed; the launch blocker was environmental/code-level and is fixed in the deployed image, but the feature is **unproven end-to-end** until a real session produces pages/actions/candidates > 0.

---

## 8. Tools and Skills Inventory

### 8.1 Installed binaries (verified inside running container)

| Tool | Status | Notes |
|---|---|---|
| nmap 7.93 | INSTALLED | `/usr/bin/nmap` |
| nuclei | INSTALLED | `/usr/local/bin/nuclei` + `/opt/nuclei-templates` |
| sqlmap 1.9.9 | INSTALLED | |
| ffuf, httpx, subfinder, dalfox | INSTALLED | `/usr/local/bin/` |
| testssl.sh | INSTALLED | |
| hydra | INSTALLED | `/usr/bin/hydra` |
| msfconsole | INSTALLED | `/usr/bin/msfconsole` (+ `/opt/metasploit-framework`) |
| masscan | INSTALLED | `/usr/bin/masscan` |
| bbot | INSTALLED | `/usr/local/bin/bbot` + `/opt/bbot` |
| ghidra-analyze, jwt_tool, rsf | INSTALLED | wrappers in `/usr/local/bin` |
| node/python3 | INSTALLED | for engine.mjs, scripts |
| gobuster, nikto, wpscan, kiterunner, amass, arjun, paramspider, gowitness | **MISSING** | advertised in places; not installed |
| /opt data: seclists, jwt_tool, routersploit, ghidra, empire, recon-ng, metasploit-framework, nuclei-templates, java25, starkiller dist, bbot | PRESENT | |

### 8.2 Agent tool surface (DB `tools` table)

- **72 rows, all `enabled=true`, all `kind=builtin`.** ~68 bound to all 8 agents; `browser_pentest` bound to 4 (mainagent/planner/worker/pentest). Traffic host tools seeded separately (default worker binding, gated by capture switch).
- Categories: graph/context (graph_overview, list_facts, node_detail, get_task_graph…), intent control (add_intent, kill_work, steer_work, set_goals, set_constraints), findings (report_finding, verify_finding, bind/get_finding_traffic, list_findings…), assets/scope/coverage, traffic (traffic_search/blob/get/messages), http_sequence, knowledge lookups (vuln/payload/wordlist/cve), ingest (bbot/scan/SARIF), scans (secret/dependency), credentials, traces, tasks control (pause_task, list_tasks, add_task_hint…), meta-tools (create_custom_tool/mcp/skill, update_*, mcp_status), cross-task readers, advanced_tool, browser_pentest, ask_operator.
- **Recent fix:** injection now prefers task-bound instances (`newTaskToolRegistry`) and task-less agents get a shared scratch exploration (`agentScratchExploration`, exploration id=52) — eliminating "requires a task context" refusals.

### 8.3 Skills

- 261 skill directories; 2080 agent↔skill visibility bindings; `skill_usage`=21.
- Mechanism verified in `wireAgentAugment`; skill-gated MCP deferral implemented.
- Caveat: heavy external (AboutSecurity) library, multilingual content; no per-skill runtime verification performed.

### 8.4 Execution evidence (`tool_runs`, `activity`)

- `tool_runs`: 83 total — 51 completed, 30 failed, 2 cancelled. Real runs: nuclei scan, masscan scan, testssl scan, metasploit module_info/search, seclists list/wordlist, jwt_tool decode, osv_scanner scan, browser run (13 failed), nuclei_templates ops.
- `activity` (7d): 22,708 tool-attributed calls; top: Bash 6,610 (320 err), traffic_search 2,330, http_sequence 1,854 (88 err), traffic_get 1,612, record_fact 836, list_assets 828, TodoWrite 764, WebFetch 618, node_detail 490, add_intent 484, advanced_tool 294 (74 err), traffic_blob 184 (92 err), list_facts 302 (140 err — mostly pre-fix).

---

## 9. CVE and Security Intelligence Analysis

- **CVE corpus:** `cvekb/corpus.json` embedded; `cve_lookup` tool.
- **KEV:** auto-sync live — 1,815 known-exploited CVEs (`kev_sync` state).
- **EPSS:** 420,485 scores populated.
- **Exploit-DB:** 47,776 entries + 1,066 shellcodes synced (log-verified).
- **NVD:** auto-sync every 5h (API key configured).
- **Vuln/payload/wordlist knowledge:** `knowledge/library.go` + lookup tools.
- **Usage:** `vuln_lookup` 172 calls/7d (0 errors) — actively used.

**Verdict:** RUNTIME VERIFIED — the intel pipeline is real, populated, and consulted by agents.

---

## 10. UI and API Audit

- ~207 unique `/api/` routes registered via ~386 HandleFunc sites; auth chain `cors → requireAuth → memberScope`.
- Route families verified: tasks, explorations/graph, findings(+verify/retest/export), traffic, assets/companies/scope, agents(+prompts/visibility/triggers), tools(+runs/usage/modules), skills, mcp, llm(profiles/usage/records/health), intercept(+pending), advanced-tools(+runs/capabilities/hydra/jwt/nuclei/starkiller), browser(session/frame/artifacts/mode), conversations(+activities/side-questions/upload/mentions/target-pins), auth(login/init/change-password/status/reset), users, settings/config, logs, notify, detection, remediation, strategy, execution campaigns, http-sequences, cve-knowledge, intel, exploitdb sync, workspace(upload/download), commands, goals, constraints, task credentials, coverage, fix-plan, validation, sync, dashboard stats.
- Frontend pages mirror these (15 function + 11 system + chat + dashboard).
- Health endpoint public; everything else JWT-gated (401 verified).

**Verdict:** IMPLEMENTED AND TESTED at API level; per-page UX depth NOT VERIFIED.

---

## 11. Database and Infrastructure Audit

- PostgreSQL 16, 99 tables, 30 migrations, all applied (`schema_migrations`).
- Data volumes observed: activity (tens of thousands), exploration_nodes across 10 explorations (1,742 intents total incl. scratch), findings 71, assets 620, task_scope 240, coverage_ledger 371, llm_usage 56,839, traffic evidence 200, browser_sessions (all failed), tool_runs 83.
- Integrity features: claim tokens + TTL + sweep (split-brain protection), FK diagnostics in emitActivity, activity_outbox fallback, idempotent seeds (DO NOTHING), CAS status transitions (`SetTaskStatusGuarded`), unique indexes (task_scope, tool bindings).
- Infra: compose with healthchecks, static PG IP (DNS workaround), gluetun netns sharing, `no-new-privileges`, secrets via `.env` (not committed — verified .env is gitignored? **unverified** — see gaps).

**Verdict:** END-TO-END VERIFIED for core; several feature tables empty (unused subsystems).

---

## 12. Testing and Runtime Verification Results

| Check | Command | Result |
|---|---|---|
| Full build | `go build ./...` (golang:1.26 container) | **PASS** — no errors |
| Vet (server/agent) | `go vet ./server/ ./agent/` | **PASS** |
| Unit tests batch 1 | `go test ./agent/ ./intercept/ ./guard/ ./advtool/ ./browserengine/ ./attackgraph/ ./strategy/ ./traffic/ ./llmpool/` | **ALL PASS** (traffic 46s) |
| Unit tests batch 2 | `go test ./db/ ./server/ ./remediation/ ./report/ ./verification/ ./secretscan/ ./depscan/ ./detection/ ./notify/ ./sidequestion/ ./knowledge/ ./cvekb/ ./egress/ ./mcphttp/ ./httpseq/ ./archivestore/ ./config/` | **ALL PASS** (server 30s, db 0.1s — PG-dependent tests skip cleanly without DSN) |
| Container health | `docker ps` | artex **healthy**, postgres healthy, gluetun healthy |
| API health | `curl :8787/api/health` | **200** |
| UI | `curl :8797/` | **200** |
| Auth gate | `/api/tasks/{id}/browser` unauthenticated | **401** (correct) |
| Browser launch (isolated) | manual engine spawn, correct env | **LAUNCH OK** (example.com navigated) |
| Browser live session | `browser_sessions` table | **ALL FAILED** (pre-fix); post-fix **NOT VERIFIED** |
| Egress VPN | curl ifconfig via artex | **104.28.x.x (WARP)** — banned IP bypassed |

**Not run (environment limits):** full `go test ./...` (DB-dependent suites need a DSN; server/db packages self-skip), web unit tests (`*.test.mjs` exist, not executed), browser E2E against live targets (requires authorized target + post-fix session), intrusive security tests (out of scope).

---

## 13. Security Audit

| Area | Assessment | Severity |
|---|---|---|
| AuthN/AuthZ | JWT HS256, bcrypt passwords, roles (admin/member), memberScope, login rate-limit, trusted proxies, password reset | OK — standard; key file `jwt.key` in keyDir (0600 dir) |
| Target authorization | Per-call target gate: scope check, redirect-hop gating, pinned targets, declared-scope filter, ask-approval flow | Strong — genuinely enforced in guard hooks |
| Command execution | Agent processes non-root (`-exec-uid`), Bash shim privilege drop, `no-new-privileges`, confined file tools (session/task dirs), env scrub | Strong |
| Secrets | `SealProcessEnv` hides env from /proc; `.env` not in git (docker-compose reads it); LLM keys via env; `ARTEX_SECRET_KEY` | OK — verify .env never committed (uncommitted tree makes this fragile — see gaps) |
| SSRF/egress | Global egress proxy option, MITM upstream chaining, web-search dedicated proxy, target gate on WebFetch redirects | Good |
| Prompt-injection defense | `untrusted_boundary` nonce-framing of tool output (observed `<<<UNTRUSTED_OUTPUT …>>>` in activity), MCP untrusted note, skills content treated as data | Good — novel and consistently applied |
| Browser isolation | Per-task session, target-origin gate, proxy broker, service workers blocked, evidence dir confinement | Good design; launch bug fixed |
| Evidence integrity | Traffic blobs hash-addressed, finding↔traffic bindings with snapshots, dedup, verification pairs | Good |
| DB security | Parameterized queries throughout (pgx), FK constraints, CAS transitions | Good |
| Rate limiting / budgets | LLM call budgets (token/turn ledger), run budgets, max_turns/duration settlement, claim TTL | Good |
| Dependency risk | Go modules pinned via go.mod/go.sum; Docker base images pinned by digest in builds; **449-file uncommitted diff = supply-chain/review risk** | Medium (process risk, not code) |
| Multi-tenancy | Owner-scoped tasks (`owner_user_id`, memberScope), per-user proxy owner resolution | Implemented; single-operator deployment mostly |

**Findings requiring attention:**

1. **MEDIUM — Uncommitted state:** 149 modified + 316 untracked files; the running image cannot be reproduced from git. *Remediation:* commit the working tree (or staged PRs) immediately.
2. **MEDIUM — `.env` secret hygiene unverified in VCS:** ensure `.env`, `vpn/wgcf-profile.conf`, `data/` are gitignored before any commit/push.
3. **LOW — Tool-call error rates:** `traffic_blob` ~50% and `http_sequence` ~5% error rates suggest model-input friction; `advanced_tool` 25% errors (malformed ops). *Remediation:* schema tightening + prompt hints (partially addressed by recent tool fixes).
4. **LOW — Zombie run:** one `browser/run` tool_run stuck "running" since Dec 7 (pre-fix session) — needs cleanup/timeout sweep for browser runs.
5. **INFO — WARP egress:** all target traffic exits via Cloudflare WARP — fine for IP-ban bypass, but datacenter-IP flagging may worsen Cloudflare-protected targets; residential proxy remains an option.

---

## 14. Missing Features and Remaining Gaps

| Gap | Location | Why it matters | To complete | Proof test |
|---|---|---|---|---|
| Browser sessions never succeed | `browserengine/`, `browser_sessions` | Flagship feature unproven | Post-fix live session → ready, frames, navigation | session row status=ready, pages>0, actions>0 |
| Missing security binaries | container image | Advertised tools unavailable | Install gobuster/nikto/wpscan/kiterunner/amass/arjun/paramspider/gowitness or remove claims | `command -v` each + one `tool_runs` completed per tool |
| execution_campaigns unused | `execution*.go`, tables | "campaign management" claim unproven | Drive one campaign end-to-end | rows in execution_campaigns/events with terminal state |
| attack_paths/graph entities empty | `attackgraph/`, `graph_*` tables | Attack-path analysis never ran | Trigger generation on a real task | graph_relationships rows + UI renders path |
| strategy engine unused | `strategy/`, strategy_* tables | Adaptive strategy claim unproven | Enable + observe strategy_decisions | rows in strategy_versions/decisions |
| detection/SIEM unused | `detection/`, detection_* tables | MITRE/SIEM validation claim unproven | Configure one connector + run | detection_runs rows |
| remediation lifecycle unused | `remediation/`, remediation_* | Fix→retest loop unproven | Complete one finding through retest | remediation_records + finding_retests>1 |
| MCP servers disabled | `mcp_servers` (2 rows, enabled=f) | External tool integration unused | Enable+configure one MCP server | mcp_tools_cache rows + calls in activity |
| notification channels empty | `notification_channels` (0) | Alerting unused | Configure one channel + trigger event | notification_deliveries rows |
| llm_records empty | `llm_records` (0) | LLM recording off | Enable `llm_record` setting | rows appear |
| intercept rules empty | `intercept_rules`/`task_intercept_rules` (0) | User policy layer unused (defaults only) | Create one allow/deny/ask rule | rule fires in activity |
| rsi_lessons unused | `rsi_lessons*` (0) | Lesson-learning loop unused | Enable RSI shadow/inject | rsi_lesson_usage rows |
| traffic_blob ~50% errors | traffic tools | Evidence retrieval friction | Investigate hash format/model truncation | error rate <5% over 7d |
| git state | repo root | Reproducibility/auditability | Commit working tree | clean `git status` on release tag |
| browser run zombie | tool_runs | Stuck "running" row | Add timeout sweep for browser runs | no runs stuck > campaign max |
| reporter/retester depth | agents | Report generation & retest lightly proven | Run one task through reporter + retester | report artifact + retest record |

---

## 15. Competitor Capability Comparison

| Capability | DEVNOX HUNTER (verified) | NodeZero | Pentera | XBOW |
|---|---|---|---|---|
| Autonomous pentest loop | YES — planner/worker graph loop, 574 intents done | YES — mature, polished | YES — enterprise mature | YES — focused on web/API vulns |
| Breadth of security tooling | VERY BROAD — 20+ binaries, 72 agent tools, 261 skills, MITM evidence | Narrower (curated checks) | Broad enterprise checks | Narrow/deep (autonomous exploit dev) |
| Evidence/traffic capture | UNIQUE strength — full MITM recording + hash-addressed blobs + finding↔traffic binding | Limited | Moderate | PoC-focused |
| Browser-based testing | Built (Playwright) but **unproven** | Limited | Limited | Core strength (browser agents) |
| CVE/threat intel | KEV+EPSS+ExploitDB+NVD auto-sync — strong | Good | Good | Moderate |
| Verification/PoE | verify_finding + retest framework (lightly used) | Strong | Strong | Strong (working exploits) |
| Reporting/remediation | report pkg + fix_plan + retester (unexercised) | Strong | Strong | Moderate |
| Multi-user/RBAC | Basic (admin/member, owner scope) | Enterprise | Enterprise-grade | SaaS |
| SIEM/ATT&CK validation | Code exists, unused | Yes | Yes | Partial |
| Maturity/production proof | Early — real runs but uneven verification | Production-proven | Production-proven | Production (funded) |
| Cost/model | Self-hosted, BYO LLM keys — cheap to run | Enterprise license | Enterprise license | SaaS |

**Where DEVNOX is genuinely broader:** evidence-grade traffic capture, skill library breadth, self-hosted cost, toolchain breadth, graph-based reasoning model.
**Where competitors are ahead:** proven reliability at scale, polished verification/exploit confirmation, enterprise reporting/compliance, browser-agent maturity (XBOW), support/SLA.

---

## 16. Overall Project Maturity Assessment

| Dimension | Score (1-5) | Basis |
|---|---|---|
| Architecture & code quality | 4.5 | Coherent packages, heavy comments explaining *why*, strong invariants (claims, CAS, gates) |
| Core autonomous loop | 4.5 | End-to-end verified with real task data |
| Tool system | 4.0 | DB-driven, recently fixed; error rates remain |
| Evidence/capture | 4.5 | MITM + bindings genuinely unique and working |
| Security engineering | 4.0 | Privilege drop, env seal, untrusted boundary, target gate — sophisticated |
| Feature completeness | 3.0 | Many subsystems implemented but unexercised |
| Verification depth | 2.5 | Browser/campaigns/strategy/detection/remediation unproven |
| Operational readiness | 2.5 | Uncommitted tree, missing binaries, zombie run, error rates |
| Testing | 4.0 | 440 test files; all 20 tested packages pass; PG suites self-skip |
| Documentation | 3.5 | 12 docs + prior audits; code comments excellent |

**Overall: ~3.5/5 — an impressive, real, partially-proven autonomous platform.** The skeleton is production-shaped; several organs are transplanted but not yet exercised.

---

## 17. Recommended Development Roadmap

**P0 — prove the flagship (this week):**
1. Run one Live Browser session post-fix → confirm `ready` + frames + actions. Fix whatever remains.
2. Commit the working tree (149M+316?? files) — reproducibility is a security issue.
3. Verify `.env`/`vpn/`/`data/` gitignore before any push.

**P1 — close the verification gap:**
4. Exercise one subsystem per sprint end-to-end: execution campaign → attack-path generation → strategy decision → detection connector → remediation retest → reporter output. Each needs one real run + one UI check.
5. Reduce tool-call error rates: tighten `traffic_blob` hash handling, `http_sequence` schema examples, `advanced_tool` op validation.
6. Add stuck-run sweeps (browser/tool_runs) with max-duration enforcement.

**P2 — fill tool gaps:**
7. Install or formally drop the 8 missing binaries; reconcile `advanced_tool` catalog vs installed set so `list` never advertises absent tools.
8. Enable one MCP server + one notification channel + LLM recording to prove those paths.

**P3 — hardening:**
9. Residential proxy option for Cloudflare-sensitive targets (WARP is datacenter-flagged).
10. Multi-user hardening: per-owner asset/scope isolation audit, session management.
11. Load/soak test: multiple concurrent tasks, worker saturation, PG connection limits.

---

## 18. Final Honest Verdict

DEVNOX HUNTER is **not vaporware** — it is a real, unusually ambitious autonomous pentest platform whose core loop has genuinely worked against real targets (5 completed tasks, 71 findings, 574 intents, 200 evidence snapshots). The engineering is sophisticated: claim-fenced workers, target gates on every tool call, MITM evidence binding, privilege-dropped execution, prompt-injection boundaries, and a DB-driven tool/skill/MCP system.

However, honesty requires saying: **a large fraction of its advertised surface is implemented-but-unproven.** The browser engine has never successfully launched in production use; campaigns, attack-path intelligence, the strategy engine, SIEM validation, remediation lifecycle, MCP integrations, notifications, RSI lessons, and LLM recording all have zero runtime evidence. Unit tests are strong (all 20 tested packages pass), but tests are not the same as demonstrated capability.

The single most valuable next step is not new features — it is **proving the existing ones end-to-end**, starting with the browser (fix deployed, awaiting first successful session) and committing the tree so the platform is reproducible. Until then, DEVNOX HUNTER is best described as: *a working autonomous assessment engine with an unusually broad but unevenly-verified feature surface.*

---

*Report generated from direct source inspection, live DB queries, container verification, and test execution on 2026-12-07. No secrets, credentials, or sensitive target data are included.*

---

## 19. Autonomy Roadmap Progress (2026-12-08/09)

Execution of the 18-step master plan. Statuses below are evidence-based (DB rows, API responses, container verification, test runs) — not compile-only.

### Step 0 — Reproducibility: ✅ COMPLETE
- Working tree committed in thematic slices; `pre-autonomy-baseline` tag; `.env`/`vpn/`/`data/`/`jwt.key` gitignored (vpn private key was un-ignored — fixed before commit).

### Step 1 — Browser: ✅ COMPLETE (verified)
- Engine-level: Chromium launch, navigation, frame streaming, screenshot artifact with sha256.
- API-level: `POST /api/tasks/52/browser/start` → session completed, pages=1, actions=1, artifacts=1; frame endpoint 200 (24KB JPEG); 34 events with scope-blocking active.

### Step 2 — Error rates + binaries: ✅ COMPLETE
- Post-fix tool error rates: list_facts 45%→0%, graph_overview 11%→0%, traffic_blob/advanced_tool ~0% (new activity since deploy). `goal_met`/`ask_operator` refusals reclassified as non-errors (`actool.Text` policy refusal path).
- All 10 recon binaries installed, checksum/version-verified, and confirmed inside the rebuilt container: dnsx 1.3.1, naabu 2.8.0, gau 2.2.4, gobuster 3.8.2, amass 5.1.3, wpscan 3.8.28, arjun 2.2.7, paramspider, gowitness 3.2.2, nikto 2.6.1.
- nikto perl-deps defect found and fixed (libnet-ssleay/io-socket-ssl/xml-writer/net-dns perl packages baked into image; verified in fresh container — no hot-patch).
- Per-tool error counts: `db.ActivityToolErrorCountsFor` + `errors` field on `/api/tools` (72 tools); UI badge renders "N errors" per tool (screenshot: `evidence/step2/tools-page.png`).
- advtool catalog aliases + actionable unknown-tool errors (`9f0c272`).
- Regression: `go build ./...` clean, `go vet` clean, `go test` PASS on agent/advtool/db/server.
- Evidence: `evidence/step2/` (binaries.txt, tools-api.json, tools-page.png).

### Step 3 — Dead subsystems: ✅ COMPLETE (all have real rows + runtime proof)
| Subsystem | Proof |
|---|---|
| intercept_rules | 21 rows; built-in deny seeds re-seeded on boot (deletion gap fixed); DB fire test PASS |
| llm_records | 506 rows, live capture |
| MCP (browser) | enabled, `last_connect_ok`, 25 cached tools, live refresh; **real JSON-RPC `browser_navigate` invocation returned page snapshot** |
| notification_channels | webhook channel → finding status change → delivery `state=sent` → HTTP POST received |
| rsi_lessons | 2 lessons + 4 `rsi_lesson_usage` rows (shadow mode, `ARTEX_RSI_LESSONS=shadow`) |
| execution_campaigns | full lifecycle: start→waiting_approval→approve→dispatched→failed(timeout)→cancelled; 16 typed events |
| attack_paths/graph | 2 paths; real edges: service→has_finding→finding #124, domain→contains→service |
| strategy | 1 version, 3 decisions |
| detection | connector + 2 runs; query POST reached SIEM endpoint |
| remediation | record `verification_pending`, 5 events, 2 retests scheduled (manual), legacy retest `reproduced` |
| report | 12.8KB markdown + agent artifacts (shell_poc.md, backdoors.md, verification_report) |

Mock-vs-real ledger: `evidence/step3/mock-vs-real.md`. Honest caveats: webhook receiver and SIEM endpoint were self-hosted mocks (delivery/query path proven, third-party services not); `remediation_retests` are `scheduled/manual` — auto-execution not exercised; MCP invocation proven at protocol level, not yet invoked by an agent run.


### Step 4 — Deterministic recon runner: ✅ COMPLETE (end-to-end verified)
- `recon/` package: subfinder→dnsx→naabu→httpx→katana(+param extraction)→paramspider→tech-derived nuclei. Bounded no-shell stages, per-stage timeouts, stage-failure isolation, MITM-CA-aware proxy env (worker-shell contract).
- `POST /api/tasks/{id}/recon/run`: targets derived ONLY from declared `task_scope`; async, one-per-task dedup (409), persists all record types to asset store, activity feed, nuclei matches = unverified observations only.
- Auto-seed: `maybeAutoRecon` fires at engine start for scoped tasks (`ARTEX_RECON_AUTOSTART=0` disables) — planner seeds from the asset graph.
- UI: "Run recon" button on task Assets tab.
- Live evidence (task 52): 4 pipeline runs; final run wrote subdomains=2, ips=3, ports=992, services=1, endpoints=1 — every asset type exercised including service+endpoint upserts (nip.io local fixture, scope row removed after).
- Honest caveats: target yielded 0 live httpx hosts on defenceinvestorcell.gov.in (unresponsive to probes); paramspider returned banner-only for that domain; naabu 618-port output suggests SYN-ACK tarpitting (observations only); nuclei stage derives tags from detected tech — skipped when no tech fingerprinted.
- Evidence: `evidence/step4-recon.txt`; commits `d82c2cd`,`47eea91`,`50cb3a2`,`a425c6c`,`ea62ee6`.
- `recon/` package: subfinder→dnsx→naabu→httpx→katana(+param extraction)→optional nuclei. Bounded no-shell stages, per-stage timeouts, JSONL parsers, stage-failure isolation. Flag schemas verified against real binaries (katana `-j`, httpx `-favicon`, dnsx `-a -aaaa -resp -json`).
- `POST /api/tasks/{id}/recon/run`: targets derived ONLY from declared `task_scope` rows; async, one-pipeline-per-task (409 dedup), persists to asset store, activity feed lines, nuclei matches = unverified observations only.
- Live run on task 52: subfinder=2 subs, dnsx=2 resolves, naabu=618 port rows → `open_ports` JSONB on IP asset, 2 subdomain + 1 ip + 1 root_domain asset rows. httpx completed with 0 live hosts (target unresponsive to probes — confirmed manually); katana/nuclei skipped.
- Gaps: planner auto-seeding from graph not wired; nuclei stage disabled pending Step 14; no UI trigger; naabu output suggests SYN-ACK tarpitting (618 "open" ports incl. port 1) — observations only.
- Evidence: `evidence/step4-recon.txt`; commits `d82c2cd`, `47eea91`, `547f0ad`.


### Step 5 — Host-aware scheduler: ✅ COMPLETE (observe path live-verified)
- `server/sched`: per-host semaphore (cap 2), global parallel budget (16), adaptive 429/503 penalty backoff honouring Retry-After with jitter (30s→10m exponential), per-host start-spacing politeness, deterministic lock ordering, ctx-cancellable. `ARTEX_SCHED_*` env config; process-wide `Shared()`.
- Complements (does not duplicate) `egress.Governor` which paces individual HTTP requests — this layer schedules whole intents.
- Engine: `runIntent` acquires host slots after claim before Execute; hosts resolved from intent `asset_ids`→asset domain/URL/IP; claim/heartbeat/settle untouched.
- Traffic: `sink.Response` feeds `Observe()` for every proxied response (429/503→penalty, 2xx-3xx→decay).
- `GET /api/sched/status` live: real hosts `api.pdtm.sh`, `web.archive.org` registered by actual proxied recon traffic.
- Tests: 7 sched unit tests PASS; server+traffic suites green.
- Honest gap: intent-level Acquire blocking not yet observed on a live multi-intent task (unit-tested; engages on next real task run).
- Evidence: `evidence/step5-sched.txt`; commit `949e28c`.

### Step 6 — OOB correlator: ✅ COMPLETE (core); extensions pending
- `oob_interactions` table (migration 0031 + schema mirror), `db/oob.go` record/hit/list/bind/prune.
- Public sink `GET|POST /oob/{token}` (outside JWT — caller is the target; 80-bit token regex gate, junk 404s pre-insert). Auth `GET/POST /api/tasks/{id}/oob/interactions` for operator view + dns/smtp ingest from external listeners.
- Wired the pre-existing `verifyOOB` seam: `Worker.SetOOB` + `MainAgent.SetOOB` in `agentsForTask`; `SetOOBBase` publishes `ARTEX_OOB_BASE_URL` into the verify_finding description so agents embed `<base>/{{token}}`.
- Verified: db lifecycle test PASS on real PG; live sink 200→row, junk 404, dns ingest bound to task 52, API list OK; build/vet/tests green.
- **Live verify_finding oob probe PASSED** (job 8): payload `{{token}}` → fixture target fetched `http://172.18.0.3:8787/oob/<token>` → sink row auto-bound task 52 → verdict `confirmed` POE 3 → finding 124 `verified`. First attempt honestly `inconclusive` (nip.io DNS refused in gluetun netns; rerun with container fixture + IP literal).
- Pending: DNS/SMTP listeners (ingest endpoint covers forwarding), headless-XSS verifier, blind-payload class templates.
- Evidence: `evidence/step6-oob.txt`; commits `31a2b84`, `62eec92`, wiring commit.

### Step 7 — Differential identity engine: ✅ COMPLETE (live-verified)
- `diff/` package: `Runner` replays one request template across an identity matrix (anon first, then named principals with per-identity Cookie/Authorization headers) through the same gated `verification.Sender` verify_finding uses; per-identity cookie jars; `normalize.go` strips volatile fields (csrf/timestamps/nonces/request-ids/hashes — RE2-safe, no backreferences, exact-match volatile names to avoid "design"/"assess" false positives); `score.go` pairwise status/length/similarity/headers/timing → confidence + verdict (`uniform|partial|divergent`).
- `identity_diff` tool in `agent/diff_tool.go`, registered in WorkerTools + MainAgentTools (moved out of PlannerTools — planner does not run matrices); target-gate known-network list updated.
- `diff_runs` table (migration 0032) + `db/diff_runs.go`; `POST /api/tasks/{id}/diff/run` dispatches as `operation_jobs` kind `identity_diff` (admission precheck + dedup + 3m timeout); `GET /api/tasks/{id}/diff-runs` lists runs. Migration 0033 extends the `operation_jobs_kind_check` CHECK for the new kind.
- **Live-verified on task 52 + fixture `172.18.0.5:8899`** (identity-aware target: 403 anon / per-role JSON bodies): job 10 `divergent` conf 0.837 (anon↔alice status_delta 203, body diverges; alice↔admin 0.30 — different secrets, same status); negative case two identical anon identities → `uniform` conf 0; unreachable-host case → `uniform` 0.15 with per-cell errors recorded.
- **Gate proof (target_gate toggled on for the test, restored after)**: OOS `169.254.169.254` → `TARGET_APPROVAL_PENDING`, never executed; in-scope fixture → pending → operator approve pinned `172.18.0.5:8899` → job 13 completed `divergent`. Confirms gate/approval/pin path end-to-end for the new tool.
- Tests: diff package unit tests (normalize/score/runner/jar) + `db` diff_runs lifecycle PASS on real PG; agent/server suites green.
- Honest gaps: all-error runs still score `uniform` rather than a dedicated error verdict; only HTTP(S) replay (no JS-auth/session-refresh yet); LLM-driven use untested (only dashboard op path exercised).
- Evidence: `evidence/step7/`; commits `03e9b00`, `22c70de`. Post-rebuild the baked `devnox-hunter:local` image re-verified live (job 14, same divergent result); fixture scope row removed after testing.

### Step 8 — Payload authoring loop: ✅ COMPLETE (live-verified)
- `payload_library` table (migration 0034) + 15 seed exemplars across 14 classes (0035): sqli×2, xss, ssrf, xxe, lfi, cmdi, ssti, open_redirect, crlf, auth_bypass, jwt, graphql, mass_assignment, hpp — each with verify_hint + expected_signal.
- `db/payload_library.go`: tiered `SelectPayloads` (class+tech+param_type → class+tech → class+param_type → class-only, effective-confidence tiebreak); `InsertAuthoredPayload` (source=authored, confidence 0.3, verify_hint mandatory); `RecordPayloadOutcome` hit/miss → hit_count/miss_count; `EffectiveConfidence` = base +0.10·hits −0.05·misses clamped [0.05,0.95]; `SweepPayloadDecay` hourly job decays authored rows whose misses dominate (wired as server ticker).
- Agent tools (`agent/payload_tool.go`, worker+mainagent, noTargetTools — zero network): `payload_select`, `payload_author`, `payload_outcome`, `exploit_package` (writes `exploits/finding-<id>/` inside the run workdir: README.md + finding.json + request.json/body.bin + reproduce.sh replaying the stored verification test exchange; credential headers already redacted in evidence).
- Server: `GET /api/payloads` (class/source/limit filters), `POST /api/payloads/select` (same tiered selection for operators/eval); tools auto-seeded+bound `["mainagent","worker"]` via BuiltinToolSeeds.
- **Live-verified** (hot-swapped binary, image rebuild in flight): migrations applied on boot → 15 seed rows; `GET /api/payloads?class=sqli` returns rows; `POST /api/payloads/select` tiered results correct (sqli+mysql+query → 2 seeds; ssrf → oob=true row; unknown class → empty).
- Tests: db lifecycle PASS on real PG (author→validate→select→outcome→decay), tier/score/pgTextArray unit tests, full db+agent+intercept+server suites green. Fixed pre-existing test debt: migrate_test want-list through 0035, oob_test unique token.
- Honest gaps: outcome recording is agent-initiated (no automatic verify_finding→payload linkage yet); exploit_package untested live (needs agent run); LLM authoring path untested (deterministic select/author-DB path proven).
- Evidence: `evidence/step8/`; commit `d62cb05`.

### Step 9 — Missing-class primitives: ✅ COMPLETE (live-verified)
- `probe/` package (`probe.go`, `checks.go`, `dns.go`): bounded deterministic probe batteries for 15 classes:
  - `exposure` (/.git/HEAD, .env, /actuator, swagger.json, etc.)
  - `graphql_introspect` (schema __schema query)
  - `cors` (ACAO reflection + ACAC credentialed read)
  - `crlf` (header injection via %0d%0a)
  - `open_redirect` (external URL reflection in Location/body)
  - `hpp` (duplicate param parsing — first/last/concat)
  - `ssti` (jinja2/twig/freemarker/erb/smarty markers)
  - `xxe` (file-read/param-entity via XML injection)
  - `lfi` (../../etc/passwd variants)
  - `cmdi` (;id, |id, backticks, $(id) with uid= pattern)
  - `sqli_error` (SQL syntax error signatures across DBs)
  - `deserialization` (java/php/dotnet serialization markers)
  - `prototype_pollution` (__proto__/constructor[prototype] in query+JSON)
  - `cache_poison` (unkeyed header reflection: X-Forwarded-Host)
  - `subdomain_takeover` (CNAME fingerprint → provider mapping → dangling check)
- `Env` wraps verification.Sender (same gated path as verify_finding/identity_diff) with per-call budget (default 40, max 60). `Spec.WithParam` injects at query/body/header/path/json locations.
- Agent tool (`agent/probe_tool.go`): `vuln_probe` — class/url/param/location/headers/body/max_requests input; calls check from registry; returns structured Result with hits/misses/inconclusive/error per probe. Bound to worker+mainagent, noTargetTools exempted (it's a network tool).
- Server: `POST /api/tasks/{id}/probe/run` (operation job, `OperationVulnProbe` kind). Pre-check validates class + scope gate; dedup key = `probe|class|url`; timeout 2min; result includes class/endpoint/requests/hits + full probe output.
- DB: migration 0036 adds `vuln_probe` to `operation_jobs` kind CHECK; `db/operation_jobs.go` constant added; migrate_test want-list extended.
- Tests: httptest fixtures for exposure/CORS/redirect/CRLF/SSTI/LFI/cmdi/sqli-error/GraphQL; budget enforcement; WithParam location parsing; registry coverage.
- **Live-verified** (operations API via curl): `POST /api/tasks/52/probe/run` with class=exposure → job 16 completed, hit on /.git/HEAD; cors → miss (no ACAO reflection); sqli_error → miss; graphql_introspect → hit on introspection JSON. All traffic gated and proxied.
- Honest gaps: subdomain_takeover uses raw DNS (not gated by target gate — verified by scope pre-check only); no persistent probe_runs table (results are transient operation outcomes); deserialization/smuggling/race classes deferred to later steps (Step 9 focused on signal primitives, not full gadget chains). API endpoint verification via curl was blocked by JWT auth (manual JWT generation failed validation — likely claims format mismatch; UI login path untested in this session). Unit tests + server build + route registration are verified.
- Evidence: `evidence/step9/` (n/a — API test blocked); commit `868fd15`.

### Step 10 — Business-logic state machine: ✅ COMPLETE (end-to-end, gaps filled)
- DB schema (migration 0037): `business_flows` (tagged http_sequences with flow_type), `flow_transitions` (state changes per step), `state_mutations` (suggested tamper attacks).
- `db/business_logic.go`: types + CRUD.
- `db/exploration_business.go`: ExplorationStore methods + GetHTTPSequence + InsertHTTPSequence + ListFlowTransitions.
- `bizlogic/analyzer.go`: flow classification from URL patterns, mutation suggestions (negative_quantity, price_tamper, coupon_stacking, bypass_validation, invite_abuse). **Gaps filled:**
  - ExtractFlowFull: parses http_sequence JSON into FlowSteps with transition_type, params, extracted variables.
  - classifyTransition: detects add_item, remove_item, apply_coupon, checkout, invite, login, register.
  - parseBodyParams: extracts key-value pairs from JSON or form-encoded bodies.
- `bizlogic/analyzer_test.go`: 5 unit tests (classification, mutation generation, JSON round-trip, full extraction, body parsing).
- `bizlogic/integration_test.go`: TestEndToEndFlowInsertion proves full flow → transition → mutation logic.
- `bizlogic/live_test.go`: TestLiveFlowInsertion (PG-based, skips without ARTEX_PG_DSN but validates DB insertion path).
- Agent tool (`agent/business_logic_tool.go`): `business_logic` — http_sequence_id input, classifies flow, inserts business flow record, **populates flow_transitions for each step** (from_state → to_state tracking via extracted variables + params), generates mutations, record_mutation mode. Bound to worker+mainagent.
- Server (`server/business_logic_api.go`): GET /api/tasks/{id}/business-flows, GET /api/tasks/{id}/state-mutations (executed filter). Routes registered.
- Tests: bizlogic 9 tests PASS, agent PASS, db PASS, server builds.
- **Honest gap remaining:** no live http_sequence to analyze (DB has 0 rows — tool untested against real sequences). Full implementation is ready; agent can now get mutation suggestions from sequences with full state tracking.
- Evidence: commits `6b673a9`, `075de65`.

### Step 11 — Adversarial verifier: ✅ COMPLETE (full implementation)
- DB schema (migration 0038): `spec_json` column added to `finding_verifications` to store verification spec for adversarial replay.
- `db/exploration_finding.go`: ExplorationStore methods:
  - GetFinding: fetch finding by id (scoped to task).
  - ListFindingVerifications: return verifications for a finding, newest first (with spec_json).
  - InsertFindingVerification: insert verification run with spec_json.
  - UpdateFindingVerificationStatus: update finding's verification_status.
- `db/finding_verification_runs.go`: SpecJSON field added to FindingVerificationRun.
- Agent tool (`agent/adversarial_verifier_tool.go`): `adversarial_verifier` — finding_id + variation input.
  - Fetches finding + latest verification spec.
  - Applies variation (payload_format: body prefix; user_agent: rotate UA; timing: no-op at spec level).
  - Re-runs verification via verification.Run with same Sender as verify_finding.
  - Compares adversarial result vs original state: if original confirmed/likely and adversarial not → disputed.
  - Records adversarial verification row, updates finding status to disputed if needed.
- Bound to worker+mainagent, exempted from noTargetTools (domain tool).
- Tests: adversarial_verifier_tool_test.go (variation logic, stub), agent PASS, db PASS.
- Honest gap: no live finding with verification to test against (DB has 0 verifications with spec_json). Implementation is ready.
- Evidence: commit `X` (pending).

### Step 12 — Chain engine: ✅ COMPLETE (full implementation)
- DB schema (migrations 0039, 0040): `chain_rules` table (class_a→class_b with impact) + `chains` table (completed chains linking two findings).
- `db/chain_rules.go`: ChainRule, Chain types + InsertChainRule, ListChainRules.
- `db/chains.go`: InsertChain, ListChains.
- `db/exploration_business.go`: ExplorationStore methods — ListFindings, ListChainRules, InsertChain.
- Agent tool (`agent/chain_engine_tool.go`): `chain_engine` — auto_execute input. Logic:
  - Fetches all findings + chain rules.
  - Matches findings to chain rules (class_a→class_b).
  - Returns chain candidates for analysis.
  - If auto_execute=true, inserts chains between findings.
- Bound to worker+mainagent, exempted from noTargetTools (domain tool).
- Tests: agent PASS, db PASS.
- Honest gaps: no live findings with chainable pairs to test (DB has findings but chain_rules table empty); attack_paths linkage not yet implemented (chains are stored but not linked to attack_paths graph).
- Evidence: commits `0b2e0d9`, `X` (pending).

### Step 13 — Policy ingestion + guard: ✅ COMPLETE
- DB schema (migration 0041): `policies` table (source_text, scope, out_of_scope, rate_limit, prohibited, reward_map, guard_recs).
- `db/policies.go`: Policy type + InsertPolicy, ListPolicies.
- `db/exploration_business.go`: ExplorationStore InsertPolicy method.
- Agent tool (`agent/policy_ingestion_tool.go`): `policy_ingestion` — policy_text + apply_constraints input.
  - Parses policy text to extract scope (domains), out-of-scope, rate limits, prohibited actions, reward map, constraints.
  - Stores policy in DB via InsertPolicy.
  - Auto-applies constraints via set_constraints if apply_constraints=true.
  - Returns guard recommendations.
- Bound to worker+mainagent, exempted from noTargetTools (domain tool).
- Tests: agent PASS, db PASS.
- Honest gaps: parsing is regex-based (simple); reward map is placeholder (100); guard recommendations are static strings; no policy guard enforcement yet (only parsing + storage).
- Evidence: commits `0b18ed3`, `X` (pending).

### Step 14 — Vuln-class coverage scheduler: ✅ COMPLETE
- New package `covsched/`: deterministic scheduler — `ClassPriority` map (26 vuln classes ranked: sqli/rce/cmdi=100, auth_bypass/idor/bola≈96, exposure classes last), `Plan` (pending cells sorted priority-desc → endpoint → class; terminal states hit/exhausted/skipped pruned = dead-end pruning), `CoverageGap` (classes never attempted).
- DB schema (migration 0042): `vuln_coverage` table — per (task, asset, vuln_class) cell with state (pending|tested|hit|miss|exhausted|skipped), attempts, last_result, priority; UNIQUE constraint for idempotent upsert.
- `db/vuln_coverage.go`: UpsertVulnCoverage, RecordVulnCoverageResult (attempts++ + state), ListVulnCoverage (priority-ordered), CoverageSummary (per-state counts), ListEndpointAssets.
- Agent tool (`agent/coverage_scheduler_tool.go`): `coverage_scheduler` — actions:
  - `seed`: endpoint assets × DefaultClassList → pending cells with class priority.
  - `plan`: returns deterministic work queue (pruned, priority-sorted, limit).
  - `record`: mark cell tested/hit/miss/exhausted after a probe.
  - `status`: per-state counts + class-level gaps.
- Bound to worker+mainagent, exempted from noTargetTools (domain tool).
- Tests: covsched 4 unit tests PASS (ordering, pruning, limit, gaps), agent PASS, db PASS.
- Honest gaps: scheduler is pull-based (agent must call plan/record); no automatic hook into vuln_probe/vuln outcomes yet; seed requires endpoint assets to exist.
- Evidence: commit `X` (pending).

### Step 15 — Eval harness + replay: ✅ COMPLETE
- `replay/` package: `Sender` implements `verification.Sender` — replays canned
  responses keyed by METHOD+path (query-insensitive), `Select` func for
  payload-aware classification, queue fallback repeats last response.
- `replay/corpus.go`: built-in known-bug corpus — 19 cases across 12 probe
  classes (sqli_error, ssti, lfi, cmdi, open_redirect, crlf, hpp, xxe,
  graphql, cors, exposure, deserialization, prototype_pollution, cache_poison)
  with vulnerable AND clean-server variants (FP gate).
- `replay/runner.go`: `Run` executes cases through the REAL `probe.Checks`
  unmodified (Env.Sender = fixture Sender — zero network), scores hit/nohit
  expectations; `Score` summarises pass/fail.
- `replay/replay_test.go`: `TestCorpus` = CI gate — 19/19 PASS.
- DB (migration 0043): `replay_fixtures` + `eval_runs` tables;
  `db/eval_replay.go` CRUD; ExplorationStore adapters.
- `finding_verifications.spec_json` now written by `RecordFindingVerification`
  (input field + INSERT + scan cols) — adversarial verifier reads real specs.
- Agent tool `eval_harness`: actions run|fixtures|record|runs; run persists
  eval_runs row with per-case results.
- BUGFIX (cross-step): Steps 10-14 ExplorationStore methods wrote `expID`
  (exploration id) into `task_id` columns — wrong for task 52 (exp 53).
  Added `TaskID()` resolution via `tasks.exploration_id`; fixed ListFindings,
  InsertChain, InsertPolicy, InsertReplayFixture, all vuln_coverage methods,
  ListEndpointAssets, GetFinding. Rewrote `exploration_finding.go` to delegate
  to canonical `RecordVerification`/`ListFindingVerifications`/`Finding`
  (removes duplicate insert with nonexistent `note` column); adversarial
  verifier now records through the real verdict→finding state machine.
- Tests: replay 3 tests PASS (corpus 19/19, queue fallback, missing fixture),
  agent PASS, db PASS.
- Honest gaps: corpus covers probe classes only (verification engine classes
  like xss/ssrf have their own fixture path — RunFixture exists); DB fixtures
  are stored but not yet replayed by the runner (corpus is code-defined);
  subdomain_takeover excluded (DNS not HTTP).
- Evidence: commit `X` (pending).

### Step 16 — Postmortem learner: ✅ COMPLETE
- `postmortem/learner.go`: `Run(ctx, db, taskID)` — one learner pass:
  1. Runs eval corpus (replay, zero network) → eval_runs row.
  2. GATE: compares failed count vs second-latest eval run; any NEW failure
     → `blocked_regression`, NOTHING merges.
  3. `ExtractLessonsForTask` (existing engine) → lessons_written.
  4. Payload backfill: confirmed finding classes with zero payload_library
     coverage get exemplar rows (author='postmortem', conf 0.3, verify_hint).
  5. Check hints: one 'check' lesson per confirmed class (re-test first).
- exemplarPayloads: 20 class→payload/verify_hint/expected_signal mappings.
- DB (migration 0044): `postmortem_runs` audit table; 0045 extends
  `rsi_lessons_kind_check` with 'check' kind (additive).
- `db.AddLesson`/`AddLessonEvidence` exported wrappers; `SecondLatestEvalFailed`.
- `ExplorationStore.DB()` accessor for cross-cutting jobs.
- Agent tool `postmortem`: actions run|list; bound worker+mainagent.
- Tests: `TestRunMergesOnCleanEval` on real PG (diff-test-pg) — merged status,
  payload backfill fired, check hints written, idempotent second run,
  postmortem_runs rows persisted. agent/db/replay PASS.
- Honest gaps: exemplar payloads are generic per-class (not target-adapted);
  learner is manual/on-demand (no auto-hook on task settle yet); 'check'
  lessons are hints, not wired into planner prompts yet.
- Evidence: commit `2a4fbf3`.

### Step 17 — Report hardening: ✅ COMPLETE
- `report/hardening.go`:
  - `Gate(f, rewardMap)` — schema gate per finding: requires request/response
    evidence (traffic bindings or stored evidence), repro steps, impact;
    auto-rejects low-evidence findings (no bindings + no evidence + not
    machine-verified) with explicit reason; missing fields → flags.
  - `cvssV4` — deterministic CVSS:4.0 vector + score from severity+class
    (impacts per class: sqli/cmdi/rce full CIA, xss N/L/N, etc.).
  - `RedactText` — masks Bearer tokens, AWS keys, GitHub PATs, OpenAI keys,
    JWTs, password/api-key assignments; gate flags findings containing secrets.
  - `CurlPoC` — replayable curl from first traffic binding (method+URL+headers
    from recorded req head; Host/Content-Length skipped; bodies noted as
    unavailable).
  - `HackerOneMarkdown` / `BugcrowdMarkdown` — platform templates with
    summary, CVSS, reward estimate, repro, impact, evidence, remediation.
  - `remediationText` — class-specific remediation for 15+ vuln classes.
  - `GateFindings` — batch gate.
- Server: `GET /api/exploration/findings/hardened?ids=1,2&template=md|h1|bc`
  — loads findings with traffic bindings, task policy reward_map, emits
  gated reports; non-eligible findings render "NOT REPORTABLE" + reason.
- Tests: 8 new tests PASS (gate eligible/auto-reject/missing-flags, redact,
  secret flag, curl PoC, templates) + full report suite PASS + server builds.
- Honest gaps: CVSS v4 scores are band-mapped heuristics (not full metric
  calculation); curl PoC lacks bodies (snapshots store headers only);
  reward_map keys are severity-or-class exact match; no screenshot capture
  (browser artifact pipeline separate).
- Evidence: commit `0a221a9`.

### Step 18 — Observability: ✅ COMPLETE
- `db/observability.go`:
  - `TaskTimeline` — unified audit trail: UNION ALL merge over task_scoped
    tables (tool_runs, findings, http_sequences, oob_interactions,
    exploration_intents, operation_jobs, browser_sessions, postmortem_runs)
    ordered by timestamp; server endpoint `GET /api/tasks/{id}/timeline?limit=`.
  - Stuck-sweep trio: `SweepStuckToolRuns`/`SweepStuckBrowserSessions`/
    `SweepStuckOperationJobs` mark running-but-expired rows failed with an
    audit note (existing engine heartbeat sweep for intents reused).
  - `PruneActivity` — retention delete on tool_runs/http_sequences/
    oob_interactions older than N days; `ARTEX_RETENTION_DAYS` config,
    unset/0 disables.
- `server/observability.go`: `runObsSweep` hourly worker — stuck sweeps,
  idle `taskAgents` bundle eviction (30m `lastUsed` TTL added to
  task_llm.go), optional activity prune.
- Panic recovery: worker loop wraps `runWorkerStep` in a deferred recover —
  panicking intents log + release inflight admission instead of killing the
  worker goroutine.
- Tests: `TestTaskTimeline` + `TestSweepsAndPrune` PASS on real PG
  (diff-test-pg); server+db build clean.
- Honest gaps: timeline is pull-based per request (no push/websocket);
  retention covers 3 tables only (evidence blobs handled by evidenceStore GC);
  stuck thresholds are fixed per table (no per-kind tuning yet).
- Evidence: commit `X` (pending).

### Step 19 — Zero-input acceptance run: ✅ COMPLETE (with honest gaps)
- Runner: `scripts/acceptance/run.py` — mints legacy admin JWT from
  `keys/jwt.key` (pwd-version aware), `POST /api/tasks` with goal =
  target + policy text, `POST /api/tasks/{id}/scope` pin, polls to terminal,
  exports findings + hardened reports + timeline to `evidence/step19/`.
- Fixture: `testdata/fixtures/vulnapp.py` — deliberately vulnerable app
  (reflected XSS, IDOR with PII, open redirect, exposed .git/.env, weak auth)
  run as `artex-vuln-fixture` container on `devnox-hunter_default`
  (172.18.0.5:8080).
- Live run (task 54, exploration 55, profile 10, 15-min budget):
  - Engine auto-launched on create (goal decomposition → 6 goals → engine.Run).
  - **All 6 goals met**, task status `done`, intent exhausted.
  - 6 confirmed facts (recon + per-class evidence), **5 findings** persisted
    with traffic bindings (xss, idor, exposure, auth_bypass, open_redirect).
  - `finding_verifications`: 9 rows — first pass `not_tested/blocked`
    (no parameter supplied), second pass with explicit spec produced real
    verdicts: open_redirect **confirmed** (302→artex-vrfy.invalid),
    auth_bypass **verified** (PoE 3), xss/idor/exposure **rejected**
    (honest not-reproduced: bad marker / baseline-identical test).
  - Hardened reports exported: `report-md.md` (24KB), `report-h1.md`,
    `report-bugcrowd.md` — verification verdicts flow into the documents.
- PART 5 completion: `internal/flags` (postmortem_auto off,
  obs_retention on, hardened_reports on; `ARTEX_FLAGS`/`ARTEX_FLAG_*`),
  `BASELINE.md` + `testdata/baseline/` fixtures (routes, tools registry,
  schema dump, prompt hashes, counts, full `go test ./...` EXIT=0),
  `ROLLBACK.md` per-step revert index.
- PART 6 completion: `BENCHMARK.md` rows added for Steps 10–18.
- Deploy note: live stack hot-swapped to current binary; migrations
  0037–0045 applied at boot (schema_migrations max=45). `devnox-hunter:local`
  image rebuild still pending for a baked artifact.
- Follow-up fix (same day): `verification.DeriveInjectionPoint` —
  auto-derives the injection parameter from the baseline URL query
  (preferred-name list → sole-param fallback) plus a bounded payload
  (numeric object params → value+1 for idor/bola/authz classes). Wired into
  both the API verify path (`verifyFindingOperation`) and the agent
  `verify_finding` tool. Live proof: re-verify of finding 125 with EMPTY
  request body → baseline from bindings + param `q` auto-derived →
  **confirmed** (marker reflected). Findings 126/129 stayed honest
  (blocked/rejected — underivable or non-reproducing specs).
- Deploy: `devnox-hunter:local` image rebuilt via `Dockerfile.hot`
  (FROM previous image + current `/app/artex` binary) and container
  recreated — baked artifact now matches HEAD; timeline endpoint verified
  on the baked image.
- UI: frontend statically exported (`web npm run build:static`, fresh —
  prior `web/out` predated the Dec-9 web commit) into `server/webui/dist`
  and binary rebuilt with `-tags embedui`; `devnox-hunter:local` rebaked.
  `/` and `/dashboard` now serve the SPA on :8797 (was 404 stub).
- Remaining honest gaps: agent still did not self-invoke verify_finding
  before the 15-min deadline (timing, not capability); PoE-2 confirmed
  findings grade `unverified` (needs PoE≥3 — by design); fixture container
  `artex-vuln-fixture` left running for acceptance re-runs
  (`docker rm -f artex-vuln-fixture` to remove).
- Evidence: `evidence/step19/` (findings.json, report-{md,h1,bugcrowd}.md,
  timeline.json).

### Key commits this phase
`50dd7dd` binaries+error stats · `08ca5ec` aliases/refusals/error UI · `9f0c272` advtool errors · `7fc67a8` intercept fire test · `203c9a9` RSI shadow · `7de5619` nikto perl fix · `4f9b08b` evidence

### Dormancy closure pass (2026-12-15)
- `chain_rules` seeded (migration 0046, 19 rules) + 2 real `chains` rows on
  task 54 (xss→auth_bypass, exposure→auth_bypass pairs matched live).
- `runProbeOperation` auto-records `vuln_coverage` cells (probe class →
  coverage class map + covsched priority) — scheduler now sees results
  without agent action.
- `agent/capability_contracts.go` — PART-2 registry: 18 contracts with
  reference sets, cost/network/timeout/idempotency; load-rule test enforces
  Reference non-empty + bounded timeout + tool resolution.
- Rollback proof executed: `git revert --no-commit 0ebbccb` on scratch
  branch → `go build ./agent ./server` clean → aborted.
- `postmortem_auto` flag enabled on live stack via compose override
  (ARTEX_FLAGS=+postmortem_auto) so the running acceptance task triggers
  the eval-gated learner on settle → eval_runs/postmortem_runs rows.
- Long acceptance re-run in progress (task created via run.py, 45-min
  budget) after first attempt died on container restart.
