# DEVNOX HUNTER — Autonomous Security Reasoning & Strategy Engine

## Repository Audit (pre-implementation)

Date: 2026-11-21
Baseline commit: `e01c41e` (working tree includes Milestone A "Autonomous Tool Selection & Adaptive Chaining")
Scope: existing Go backend (`github.com/Autumn-27/artex`), Next.js dashboard (`web/`), PostgreSQL schema and migrations.

This audit was performed **before any implementation**. Its purpose is to establish what already exists, what can be extended, what is missing, and which invariants the new engine must preserve. No code for this milestone was written at the time of writing.

---

## 1. Method

The following areas were read directly (file paths relative to repository root):

| Area | Files reviewed |
| --- | --- |
| Migration engine and rules | `db/migrate.go`, `db/migrations/*.sql` (0001–0013) |
| Planner / Worker orchestration | `agent/worker.go`, `agent/engine.go`, `server/orchestration.go`, `server/task_llm.go`, `server/engine_budget.go` |
| Advanced tool registry | `advtool/*.go` (14 tools / 20 operations), `agent/advanced_tool.go` |
| Deterministic chain planner (Milestone A) | `advtool/plan.go`, `advtool/plan_test.go` |
| Server plan adapter | `server/advanced_plan.go`, `server/advanced_tools.go` |
| Admission / target gate | `server/advanced_tools.go` (`admitAdvancedRun`), `server/target_gate*.go`, `server/advanced_plan_test.go` |
| Assets | `db/assets.go`, `db/attack_graph.go` |
| Findings, evidence, verification | `db/findings.go`, `db/finding_verification.go`, `db/finding_retests.go`, `db/finding_assets.go`, `agent/tools.go` (`report_finding`) |
| Attack graph | `attackgraph/attackgraph.go`, `db/attack_graph.go`, `web/src/components/attack-graph-view.tsx` |
| Task control | `server/task_control.go`, `server/server.go:896` |
| LLM routing / budgets | `server/task_llm.go` (`taskLLMRuntime.Complete`), `server/side_questions.go`, `server/engine_budget.go` |
| Dashboard structure | `web/src/navigation/sidebar/sidebar-items.ts`, `web/src/lib/api.ts`, `web/src/lib/types.ts`, `web/src/app/(main)/system/advanced-tools/page.tsx` |
| i18n contract | `web/src/i18n/locales/tr.json` (all literal `t("…")` keys must exist) |

---

## 2. What already exists

### 2.1 Migrations are append-only and checksum-protected

`db/migrate.go` embeds `migrations/*.sql` and:

- names must match `^([0-9]{4})_[a-z0-9_]+\.sql$`, versions unique and > 0;
- each applied migration is recorded in `schema_migrations(version, name, checksum)` and runs in its own transaction;
- startup **fails closed** when the database has a version the binary does not ship, when a recorded name/checksum differs from the file, or when a pending migration is older than the newest applied one.

Newest shipped migration: `0013_advanced_tools.sql` (`tool_modules`, `tool_runs`). Therefore **this milestone must add `0014_strategy_engine.sql`** and must never edit 0001–0013.

### 2.2 Deterministic tool decision layer (Milestone A) is reusable as-is

`advtool/plan.go` contains a pure engine:

- `TargetProfile` (target, kinds, technologies, services, endpoints), `RunRecord`, `Selection`, `ChainPlan`, `PlanOptions`.
- `BuildPlan(profile, history, opts)` scores every registered operation, assigns phases (discovery → scan → TLS → token → dependencies → binary → network), returns `selected` / `skipped` with per-entry reasons, applies budget (default 5) and depth (default 8), de-duplicates completed/running operations, re-plans after failures, and reports `stop_reason` / `guidance` / `next`.
- Operator-only (`hydra/attack`) and privileged (`masscan`) operations are never silently selected: they surface with `operator_only` / privilege notes. Planning executes nothing.

This milestone **must not duplicate** this logic: strategy generation composes `advtool.BuildPlan` and adds objectives, reasoning, provenance and versioning on top.

### 2.3 Server plan adapter already derives a profile from real assets

`server/advanced_plan.go`:

- `derivedTargetProfile` reads `Assets().QueryByTask` and infers kinds/technologies/services/endpoints;
- `targetProfile` merges agent-supplied signals **additively** (never removes a graph target);
- `advancedRunHistory` reads the shared `tool_runs` table;
- `AdvancedPlan` / `AdvancedHistory` implement the `AdvancedChainPlanner` interface consumed by `agent/advanced_tool.go`;
- `GET /api/tasks/{id}/advanced-tools/plan` exposes the same plan to the dashboard;
- `seedAdvancedToolPlanActions` injects plan guidance into the task without overwriting operator edits.

The strategy engine should build target intelligence from the same sources and reuse this adapter for its planned operations.

### 2.4 Admission path, gating and policy flags are intact

`server/advanced_tools.go`:

- `admitAdvancedRun` order: registry lookup → tool enabled → `RequiresAuthorization` requires `authorize=true` → network ops require a task → **target gate precheck** (`advGatePrecheck`) → input preparation → dedup-keyed `CreateToolRun`.
- Agent entry `RunAdvancedTool` (same file, `:679`) refuses when the agent lacks a task and relies on the same admission.
- `agent/advanced_tool.go` independently refuses `!AgentAllowed || RequiresAuthorization` operations, so hydra attack cannot be dispatched by an agent even before the server check.
- `masscan` reports `privilege_required`; no capability is granted automatically.
- Metasploit/Sliver/Empire/RouterSploit/Starkiller expose version/status operations only — no exploit/payload/listener/persistence/stealth operations exist in the registry.

**Invariant for this milestone:** the strategy engine may *recommend*; it must never call the runner directly. Every execution continues to pass `admitAdvancedRun`.

### 2.5 Target intelligence sources exist but are unstructured

| Source | Storage | Provides |
| --- | --- | --- |
| Assets | `assets` + `task_asset_links`, loaded via `db/assets.go` | type, domain, root domain, IP, port, URL, service type/name, technologies, auth markers, method, params, last seen |
| Findings | `findings` | vulnclass, name, severity, status, `verification_status`, `poe_level`, evidence presence, `asset_ids`, confidence rationale, counterevidence |
| Retests | `finding_retests` | latest completed verdict reproduced/fixed/inconclusive (read by `db/attack_graph.go`) |
| Execution history | `tool_runs` | tool/operation/target/status/duration/observations |
| Attack graph | `attackgraph` analytics | deterministic nodes/edges/impacts over the above |
| Credentials | `task_credentials` (secrets never loaded) | domain/username/source only |

There is **no single object** that answers "what is confirmed, what is inferred, what is unknown, how confident, and since when". That is the core gap this milestone fills.

### 2.6 Findings and evidence discipline already exists

- `report_finding` (`agent/tools.go:1452`) requires a task context and goes through finding admission (`RecordFindingTx`), not a raw insert.
- `verification_status` is a separate, validated machine state (`db/finding_verification.go`): verified / unverified / blocked / not_assessed / false_positive; POE level 0–4.
- `findings.status` is the human disposition (pending…risk_accepted) and is intentionally independent.
- Duplicate handling and asset links exist (`db/finding_assets.go`, `db/finding_dedup*`).
- `verify_finding` re-probes through the gate/egress path and records retests.

The strategy engine must treat tool output as **observation**, require evidence for findings, and never upgrade verification state itself.

### 2.7 Attack graph can be extended, not duplicated

`attackgraph/attackgraph.go` already defines the node model (root_domain, subdomain, ip, host, service, endpoint, app, credential, finding) and an input loader (`db/attack_graph.go`) with bounded queries. It is pure analytics: never writes, never sends traffic, and labels unverified findings as hypotheses.

The strategy engine will **derive its relationship view from the same loader** and add the strategy-specific relations (application→technology, service→version, app→auth mechanism, test→result) plus confirmed/inferred provenance. No second graph store.

### 2.8 LLM routing already exists; no new provider is needed

`server/task_llm.go` builds `taskLLMRuntime` per agent (`planner`, `worker`, `main`) with the task's configured provider, retries, failover and budget accounting (`engine_budget.go`). `side_questions.go` shows the pattern of a bounded, optional one-shot completion outside the agent loop.

The reasoning engine's optional narrative enrichment will use this path with a strict timeout and a deterministic fallback. **Routing, budgets and provider configuration are unchanged.**

### 2.9 Task lifecycle controls exist

`server/task_control.go`:

- task-level pause/resume (`applyTaskControl`) with engine cancellation and persistence;
- intent-level pause/resume/cancel (`applyIntentControl`);
- batch controls; per-advanced-run cancellation (`advJobs`).

Strategy pause/resume/cancel will be **strategy-scoped** (halting autonomous selection/recommendation) and will *not* replace or bypass these controls. Task pause remains the way to stop in-flight work.

### 2.10 Dashboard structure

- Sidebar groups live in `web/src/navigation/sidebar/sidebar-items.ts` (`Functions`, `Intelligence`, `System`). `Intelligence` already contains Verification, Secret Intelligence, Dependency Intelligence, Attack Graph, Fix Planner, HTTP Sequences, CVE Knowledge, AI Usage & Budget.
- The Advanced Tools page (`web/src/app/(main)/system/advanced-tools/page.tsx`) already renders the Milestone A chain plan (profile chips, selections with reasons, skipped tools, budget/depth, stop reason, pause/cancel).
- API client is centralized in `web/src/lib/api.ts`; response types in `web/src/lib/types.ts`.
- Static export build: `NEXT_EXPORT=1 npx next build`.
- i18n checker fails the build for any literal `t("…")` key missing from `tr.json`.

---

## 3. Gap analysis against the milestone

| Requirement | Current state | Gap | Plan |
| --- | --- | --- | --- |
| Target Understanding Engine with provenance/confidence/verification/timestamps | Asset and finding rows exist; no unified profile, no confidence model, no unknown-area tracking | Missing entirely | New pure `strategy` package: `Intelligence`, `Property` (value, source, confidence, first/last seen, verification), deterministic builder from assets/findings/tool_runs/credentials |
| AI-driven reasoning with structured output | Planner emits intents as free text plus optional tool plan | No structured reasoning artifact, no explicit untested areas / missing evidence / next-and-why | Deterministic reasoning engine producing a typed result; optional LLM narrative enrichment validated against facts |
| Strategy with objectives, dependencies, expected evidence, stop conditions, authorization, unresolved questions | `ChainPlan` covers tool selection only | No objectives, no strategy versions, no reason-for-change | `Strategy` type composing intelligence + reasoning + `advtool.ChainPlan`; versioning; validation |
| Adaptive evolution after every meaningful result | Agent can call `advanced_tool plan` again; history is shared | No persisted reassessment, no diff-driven version, no decision log | `Reassess(prev, newIntel, newRuns)` → version bump only when evidence changes, with recorded reason |
| Attack-surface relationship graph | `attackgraph` analytics exist and are read-only | Some required relations (app→tech, service→version, app→auth, test→result) are implicit | Derive explicit edges in the strategy package from the same input; confirmed vs inferred flags |
| Risk-based prioritization with explanation | `advtool` scores operations; findings have severity/verification | No asset-risk priority model with factors and explanations | `priority.go`: weighted deterministic model, factor breakdown, explanation strings |
| Evidence-driven decisions | Verification fields, retests, dedup exist | Strategy layer does not consume them to request verification | Reasoning lists unverified findings / missing evidence; recommendations may target verification |
| Controlled execution (depth/budget/time/retry/dedup/cancel/pause/stop/checkpoints) | Budget/depth/dedup in `advtool`; task pause/cancel; per-run cancel | No strategy-level state machine, time limit, operator checkpoint, stop conditions, or persisted decision | `Decide()` deterministic gate + persisted strategy status; dispatch still via `admitAdvancedRun` |
| Dashboard Strategy Engine section | Chain panel exists on Advanced Tools page | No intelligence profile, objectives, priorities, decision history, strategy controls | New `/function/strategy` page backed by real endpoints |
| Persistence | Append-only migrations | No strategy tables | Additive `0014_strategy_engine.sql` |
| Tests (15 scenarios) | Milestone A has 9 pure + 5 server tests | Strategy scenarios absent | Pure tests for 13 scenarios + PG server tests for gate/hydra/history/control/shared state |

---

## 4. Design decisions

### 4.1 Layering (no duplication)

```
assets / findings / retests / tool_runs / credentials   (existing DB loaders)
            │
            ▼
strategy.BuildIntelligence   (pure, deterministic)  → Intelligence Profile
            │
            ▼
strategy.Reason              (pure)                 → Reasoning (structured)
            │
            ▼
advtool.BuildPlan            (existing, unchanged)  → planned operations
            │
            ▼
strategy.Generate / Reassess (pure)                 → versioned Strategy
            │
            ├── optional LLM enrichment (existing taskLLMRuntime) → validated or discarded
            ▼
db.strategy_versions / strategy_decisions           (new, additive)
            │
            ▼
server endpoints ──────────────► dashboard
            │
            └── agent tool `security_strategy` (planner and worker read the same rows)

Execution remains:  agent/operator → admitAdvancedRun → target gate → runner
```

`strategy` is a pure package (no DB, no network, no clock beyond injected `now`) so every rule is testable deterministically. The server adapter is the only place that touches PostgreSQL and the LLM runtime.

### 4.2 Evidence and confidence model

- Every property carries `value`, `sources[]`, `confidence` (0–1), `first_seen`, `last_seen`, `verification` (`confirmed` | `inferred` | `contradicted` | `unknown`).
- Confidence is computed from source class, never invented:
  - direct asset/technology observation → high (confirmed);
  - verified finding or reproduced retest → high (confirmed);
  - unverified finding, agent-supplied signal → medium/low (inferred);
  - contradictory evidence (e.g. retest `fixed` on a finding, or a later asset record lacking a previously inferred technology) → lowers confidence and marks `contradicted`.
- Unknown areas are explicit objects (`Unknown{Area, Why, SuggestedAction}`), e.g. "no TLS observation", "authentication mechanism not observed", "API surface present but no authorization-boundary test".
- The builder never invents a technology, service or vulnerability: values come only from stored rows.

### 4.3 Strategy versioning and reassessment

- One active `strategy_versions` row per task version; versions are append-only and linked by `SupersedesVersion`.
- A new version is written only when the deterministic input digest changes (intelligence/runs/plan objectives) **or** an operator forces regeneration. Reassessment records `reason` (what evidence changed) and a `strategy_decisions` row.
- Status state machine: `active → paused → active`, `active|paused → cancelled`, `active → completed` (stop conditions). Invalid transitions are rejected.
- `Decide` enforces: budget, depth, time limit, retry limit, duplicate prevention, stop conditions, pause/cancel, and operator-only approval. It returns `run` / `inspect` / `await_approval` / `stop` with an explanation.

### 4.4 LLM enrichment rules (deterministic validation)

The optional enricher may only:

- add narrative summaries and rationale text;
- suggest investigation objectives **referencing values already present** in the intelligence profile;
- propose priorities within the deterministic model's allowed range.

The validator rejects and records (`enrichment_rejected`) any output that: names an unregistered tool/operation, proposes hydra or any operator-only operation as automatically executable, claims a vulnerability/finding/exploitation, invents assets/technologies, or tries to change security flags, budgets or authorization. Rejected enrichment never mutates the deterministic strategy.

### 4.5 Safety invariants (unchanged and re-asserted in code)

- Target Gate and scope checks stay in `admitAdvancedRun`; the strategy layer performs no network I/O.
- Hydra remains dashboard-only + `RequiresAuthorization`; `strategy.Validate` strips it from any executable selection and `Decide` returns `await_approval`, never `run`.
- Masscan stays `RequiresPrivilege`; the engine never grants raw-socket capability.
- Metasploit/Sliver/Empire/RouterSploit/Starkiller restricted operation sets are untouched.
- Task ownership, audit logging, credential redaction and input validation are unchanged.
- F1 (spawned child task target-gate regression), F2 (MCP dial-time private-address/DNS-rebinding SSRF) and F3 (Windows evidence-directory fsync) are **not touched**.

---

## 5. Planned data model (additive only)

`db/migrations/0014_strategy_engine.sql`:

- `strategy_versions` — `id`, `task_id` (FK, cascade with the task), `version`, `status`, `strategy JSONB`, `intel_digest`, `summary`, `reason`, `created_by`, `created_at`; unique `(task_id, version)`; index `(task_id, id DESC)`.
- `strategy_decisions` — `id`, `task_id`, `version`, `kind` (generated | reassessed | paused | resumed | cancelled | completed | approved | rejected | enrichment_rejected | refused), `detail JSONB`, `reason`, `created_at`; index `(task_id, id DESC)`.

No existing table, column, row or index is altered. No data is deleted or rewritten.

---

## 6. Risks and limitations identified

1. **Sample data fidelity.** Intelligence is only as good as recorded assets/findings; a fresh task yields a profile with many explicit unknowns — this is intended behaviour, not a bug, and the reasoning layer will surface investigation objectives.
2. **LLM output trust.** Mitigated by deterministic validation and by never allowing the model to alter policy, budgets or dispatch. The model can be absent/failing; the engine still produces a complete deterministic strategy.
3. **Strategy pause scope.** Strategy pause halts autonomous *selection/recommendation*; it does not kill an in-flight tool run. Operators still use task pause and per-run cancel for that, and this will be documented in the UI.
4. **Attack-graph relations.** Edges derived from stored rows can only be as accurate as the records; inferred edges are labelled as such and never presented as confirmed attack paths.
5. **Host-only test limitations.** As in previous milestones, the Windows host cannot run some symlink/privilege tests; those are documented rather than claimed.

---

## 7. Implementation phases (subject to this audit)

1. `strategy` pure package: intelligence, relationships, reasoning, priority, strategy generation/validation/reassessment, decision gate, LLM enrichment validation.
2. `db` layer + `0014` migration; strategy store and decision log.
3. `server` adapter: build/refresh/retrieve/history/control/approve endpoints; agent tool `security_strategy`; planner/worker shared state.
4. Dashboard: `/function/strategy` page (intelligence, relationships, strategy, objectives, priority queue, evidence, decisions timeline, controls) in the `Intelligence` nav group.
5. Deterministic tests for all 15 scenarios plus PG API tests; backend build/vet, frontend typecheck/i18n/Biome/static build.
6. Five deliverables, including an honest implemented/partial/unimplemented/unverified verdict.

---

## 8. Audit conclusion

The codebase already provides the two hardest prerequisites: a deterministic, registry-aware selection engine and a strict admission/gating path. What is missing is the *understanding and reasoning layer* above them and its persistence/visibility. The milestone can therefore be implemented as **additive composition** — a new pure `strategy` package, one additive migration, server endpoints and a dashboard section — without modifying the Planner/Worker orchestration, the 14-tool registry, existing APIs, migrations, checksums or data.
