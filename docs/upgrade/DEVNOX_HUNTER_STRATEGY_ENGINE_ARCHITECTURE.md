# DEVNOX HUNTER — Autonomous Security Reasoning & Strategy Engine

## Architecture

Date: 2026-11-21
Baseline commit: `e01c41e` (Milestone A "Autonomous Tool Selection & Adaptive Chaining" present)
Companion documents:

- `DEVNOX_HUNTER_STRATEGY_ENGINE_AUDIT.md` — pre-implementation repository audit
- `DEVNOX_HUNTER_STRATEGY_ENGINE_IMPLEMENTATION_REPORT.md` — what was built, verified and not verified
- `DEVNOX_HUNTER_STRATEGY_ENGINE_TEST_REPORT.md` — actual test runs and results
- `DEVNOX_HUNTER_STRATEGY_ENGINE_API_REFERENCE.md` — endpoint and payload reference

---

## 1. Design position

The engine is a **deterministic understanding and reasoning layer** that sits above the Milestone A tool planner. It answers, per task:

1. What does the recorded evidence say the target is?
2. What is exposed, what is risky, what is unknown, and what evidence is missing?
3. What objective and operation come next, and exactly why?
4. What would justify changing or stopping the strategy?

It never sends traffic, never validates a vulnerability and never dispatches a tool. The LLM can only add narrative and grounded objectives; every decision that matters is computed in pure Go and validated before it is persisted.

Two properties are load-bearing:

- **Observation is not a finding.** Tool output, agent signals and asset rows are observations until a verification verdict or retest exists. The engine labels risk as theoretical unless verification or retest evidence backs it.
- **Autonomy stops at the admission gate.** The engine's output is a recommendation. Dispatch still happens only through `server/advanced_tools.go` `admitAdvancedRun`, which re-checks tool enablement, authorization, task context, the target gate, input preparation and duplicate keys.

---

## 2. Component map

| Layer | Package / files | Responsibility |
| --- | --- | --- |
| Pure engine | `strategy/intel.go` | Target Intelligence Profile builder (properties, facts, unknowns, digest) |
| | `strategy/graph.go` | Derived relationship graph over the same recorded material |
| | `strategy/priority.go` | Transparent risk scores (findings and open areas) |
| | `strategy/reason.go` | Structured reasoning: summary, exposed surface, techniques, missing evidence, next, skips, change triggers |
| | `strategy/strategy.go` | Objective generation, constraints, validation, versioning, lifecycle, next-step decision |
| | `strategy/enrich.go` | Validation and application of optional LLM enrichment |
| Server adapter | `server/strategy.go` | Loads recorded rows, composes the pure calls, persists versions/decisions, exposes HTTP and agent-facing methods |
| Persistence | `db/strategy.go`, `db/migrations/0014_strategy_engine.sql` | Append-only version and decision tables |
| Agent surface | `agent/advanced_tool.go` | `advanced_tool` actions `strategy`, `strategy_refresh`, `strategy_next`, `strategy_decisions` |
| Dashboard | `web/src/app/(main)/function/strategy/page.tsx` | Strategy Engine page (intelligence, graph, strategy, priorities, reasoning, plan, history, decisions, controls) |
| Client contract | `web/src/lib/types.ts`, `web/src/lib/api.ts` | Types and API methods for the payloads above |
| Navigation / i18n | `web/src/navigation/sidebar/sidebar-items.ts`, `web/src/i18n/locales/tr.json` | "Strategy Engine" entry under Intelligence; all literal keys present |

The pure package has no database, HTTP or LLM dependency. That is what makes the 15 required behaviours testable without a server or a model.

---

## 3. End-to-end flow

```
task assets / findings / retests / tool_runs        (existing PostgreSQL rows)
                │
                ▼
        strategy.BuildIntelligence ──► Intelligence profile
                │                        (properties + provenance + confidence
                │                         + findings + unknowns + digest)
                ├───────────────► strategy.BuildGraph ──► relationship nodes/edges
                │
                ▼
   advProfileFromIntel ──► advtool.TargetProfile
                │
                ▼
        advtool.BuildPlan ──► ChainPlan (selected / skipped / blocked / operator_only)
                │
                ▼
        strategy.Reason ──► Reasoning (summary, exposed, priorities, techniques,
                │                       missing evidence, next, skips, triggers)
                ▼
        strategy.Generate ──► Strategy vN (objectives, constraints, auth requirements,
                │                         unresolved, summary)
                ▼
        strategy.Validate ──► refuse to persist on error
                │
                ▼
        (optional) LLM enrichment ──► ApplyEnrichment (all-or-nothing validation)
                │
                ▼
        SaveStrategyVersion + RecordStrategyDecision   (append-only)
                │
                ▼
        strategy.Decide(strategy, runs, now) ──► run | await_approval | paused | stop
                │
                ▼
        [operator or agent] dispatches through admitAdvancedRun (unchanged gate)
                │
                ▼
        run finishes ──► finishAdvancedRun ──► reassessStrategyAfterRun
                                                (only if a version already exists)
```

Nothing on the right-hand side of `Decide` is performed by the strategy package. The package returns data; the server and the agent decide whether to act, and both paths hit the existing admission.

---

## 4. Target Intelligence Profile (`strategy/intel.go`)

### 4.1 Sources and precedence

| Verification | Default confidence | Source |
| --- | --- | --- |
| `confirmed` | 0.90 | stored asset rows, or an agent signal explicitly marked confirmed |
| `inferred` | 0.50 | agent-supplied signal with no stronger evidence |
| `unknown` | 0.30 | placeholder for a value that cannot be established |
| `contradicted` | 0.15 | later evidence contradicts the value |

Stored asset rows are always `confirmed` (0.9; 0.8 for `service/port` composites). Repeated independent observations merge: sources union, `last_seen` extends, and confidence rises by 0.03 per additional observation, capped at 0.99. A contradiction is sticky and wins over weak agreement but **does not delete** the value or its history — the UI shows it as contradicted.

### 4.2 Property groups

`kinds`, `hosts`, `endpoints`, `technologies`, `services`, `auth`. Each property carries `kind`, `value`, `sources`, `confidence`, `first_seen`, `last_seen`, `verification`, optional `notes`.

Nothing is invented. A value appears only if an asset row or an explicit signal contained it.

### 4.3 Findings as facts

Verification and the latest **completed** retest are the only inputs that confirm or contradict a finding:

| Condition | Result |
| --- | --- |
| retest `fixed`, or verification `false_positive` | contradicted, confidence 0.15 |
| verification `verified`, or retest `reproduced` | confirmed, confidence 0.90 |
| verification `unverified` or empty | neither, confidence 0.40 |
| `blocked` / `not_assessed` | neither, confidence 0.30 |

`poe_level` and evidence presence are carried through but never promote a finding to confirmed.

### 4.4 Unknown areas → investigation objectives

The builder emits explicit gaps (deduplicated, deterministic order):

- Target surface — no assets/hosts/endpoints.
- Application surface — hosts known, no web surface.
- Authentication mechanism — endpoints known, no auth observed.
- TLS configuration — no HTTPS endpoint or TLS result.
- Technology versions — technologies without any version string.
- API surface mapping — API-like surface without a `kiterunner` result.
- Known-vulnerability scan — web surface without a completed `nuclei_templates` result.
- Network service inventory — services without a `masscan` run (privilege requirement is stated, never granted).
- Finding verification — N findings without a verdict.
- Testing history — no tool run recorded.

These become investigation/verification objectives; a fresh target therefore produces an honest investigation strategy instead of a static workflow.

### 4.5 Digest

`sha256` over property values/verification, findings, unknowns and run history, truncated to 16 hex characters. It is the versioning trigger: `Reassess` only writes a new version when the digest changed.

---

## 5. Relationship graph (`strategy/graph.go`)

A derived view, not a second store. Relations:

`domain_subdomain`, `domain_app`, `app_api`, `app_endpoint`, `app_technology`, `host_service`, `service_version`, `app_auth`, `asset_finding`, `finding_evidence`, `test_result`.

Node kinds: `root_domain`, `subdomain`, `domain`, `ip`, `host`, `service`, `version`, `endpoint`, `app`, `technology`, `auth`, `evidence`, `finding`, `test`, `target`.

Confirmation rules:

- asset-derived nodes and edges: confirmed;
- finding node and `asset_finding` edge: confirmed only when the finding has a verification/retest confirmation;
- `finding_evidence`: confirmed if evidence text is stored;
- `test_result`: confirmed only when the run completed.

Inferred edges are labelled in the payload and drawn dashed in the dashboard. The graph is presented as recorded relationships, never as an attack path.

---

## 6. Risk-based prioritisation (`strategy/priority.go`)

Every finding and every open area receives a score in 0–100 with named factors:

| Factor | Effect |
| --- | --- |
| Severity base | critical 55, high 42, medium 26, low 12, unrated 15 |
| Contradicted | −35 (applied instead of verification bonus) |
| Verified | +20 |
| Retest reproduced | +12 |
| Latest retest inconclusive | +2 |
| Stored evidence | +6 |
| Proof-of-exploitation | `poe*3`, capped +12 |
| Impact class (RCE family / SQLi-XXE-SSRF / auth-IDOR) | +6 / +5 / +5 |
| Operator disposition confirmed | +8 |
| Operator disposition ignored/resolved/fixed/false_positive/duplicate | −12 |
| Linked internet-facing web/API asset | +6 |

Tiers: critical ≥60, high ≥42, medium ≥25, else low.

Every explanation ends with an explicit statement: exploitability is backed by verification/retest evidence, or **"This is theoretical risk: no verified exploitability evidence yet."** Open areas are scored 20 (+5 when endpoints exist, +3 when findings exist) and carry their suggested action.

---

## 7. Reasoning (`strategy/reason.go`)

`Reason(in, intel, plan)` returns a machine-readable `Reasoning`:

- `system_summary` — observed type, technologies, services, endpoint count, auth state.
- `exposed` — endpoints, else hosts (capped 20).
- `priorities` — the scored queue above.
- `untested` — the unknowns.
- `techniques` — technique names derived from selected plan phases plus mapped unknown areas.
- `missing_evidence` — unknown areas about verification/evidence/TLS/versions plus per-finding gaps (no verdict; verified without evidence).
- `next` — the first selected plan operation with its plan reasons.
- `skips` — every considered operation that was not selected, with status and reason.
- `change_triggers` — verdict changes, new evidence, new runs, stop conditions, operator controls.
- `deterministic: true`.

It never states a vulnerability or an attack path; it describes what is observed and what is absent.

---

## 8. Strategy generation and versioning (`strategy/strategy.go`)

### 8.1 Objectives

- One `assess` objective per plan phase that has a selected operation, carrying that phase's `tool/operation` list, expected evidence, success criteria and the shared stop conditions.
- One `investigate` (or `verify`, for verification gaps) objective per unknown, capped at 6.
- One `verify` objective per unverified finding, capped at 5, with priority derived from its risk score.
- Objectives are sorted by priority; ids are stable (`obj-<phase>`, `obj-unknown-<area>`, `obj-verify-<finding>`).

Each objective carries `tool_ops`, `expected_evidence`, `success_criteria`, `stop_conditions`, `status`, and `source` (`deterministic` or `llm`).

### 8.2 Constraints and declarations

`Constraints{Budget (1–50), MaxDepth (1–100), MaxRetries (0–5), TimeLimitMinutes (1–1440)}`.
Defaults: budget from plan or 5; depth from plan or 8; retries 1; time 60 minutes.

`authorization_requirements` lists operator-only plan skips and privilege-blocked operations (masscan), stating that the requirement is reported, not granted. `unresolved` lists every open question.

### 8.3 Validation (fail-closed)

`Validate` rejects:

- invalid status/version/task id;
- `supersedes` that is not the immediately previous version;
- zero objectives;
- out-of-range constraints;
- a planned `tool/operation` that is unregistered, not `AgentAllowed`, or `RequiresAuthorization`;
- a selected plan entry that requires authorization or is operator-only.

Warnings (persisted but not fatal): objective without rationale or expected evidence.

The server refuses to persist an invalid strategy and records a `refused` decision instead.

### 8.4 Reassessment

`Reassess(prev, intel, reasoning, plan, opts)`:

- no previous version → v1, `generated`;
- terminal state (`cancelled`, `completed`) → unchanged, no write;
- digest unchanged → unchanged, no write (unless the operator forces regeneration);
- digest changed → `version+1`, `supersedes=prev`, status carried over, `version_reason` from a diff of operations, objectives and unresolved questions.

Operator-forced regeneration with unchanged evidence still writes a version, explicitly labelled, and restarts a terminal strategy as `active`.

Writes are serialised by a process mutex and by `UNIQUE (task_id, version)`.

---

## 9. Next-step decision (`strategy.Decide`)

Precedence:

1. `paused` → action `paused`.
2. `cancelled` → `stop`.
3. `completed` → `stop`.
4. Time limit exceeded (relative to the version's `created_at`) → `stop`.
5. Depth exhausted → `stop`.
6. First selected operation that is not completed, running, rejected, cancelled, or retry-exhausted → `run` (or `await_approval` if budget is exhausted first).
7. No candidate, operator-only skips exist → `await_approval` with those operations listed.
8. Otherwise → `stop` with the plan's or a generic stop reason.

Budget is consumed by selected operations that completed, failed, were cancelled or rejected. Reasons always explain the selection, including retry counts.

The decision never dispatches. `action=run` means "this is the next operation justified by the evidence"; the caller must still go through admission.

---

## 10. Optional LLM enrichment (`strategy/enrich.go`)

Uses the existing task LLM runtime (`planner` agent, 25 s timeout, 700 max tokens) — no new provider or routing.

The model must return one JSON object with `summary`, `rationale` (objective id → text), optional `objectives`, `note`. Validation rejects the **entire** enrichment if any of these appears:

- an exploitation claim (`confirmed vulnerability`, `successfully exploited`, `RCE achieved`, `reverse shell`, …);
- a mention of hydra;
- an unregistered operation (`tool/op` that does not exist);
- an operator-only operation;
- a finding id that does not exist for the task;
- a rationale key that is not an existing objective id;
- an objective `area` that matches no recorded value or open question.

Accepted enrichment adds only a narrative (≤1200 chars), rationale text on existing objectives (≤400 chars each) and up to 3 grounded investigation objectives. It cannot change the plan, constraints, status or verification state. Rejections are persisted as an `enrichment_rejected` decision and returned in the payload.

If the model is unavailable, times out or replies with invalid JSON, the deterministic strategy is persisted unchanged.

---

## 11. Persistence

Migration `0014_strategy_engine.sql` (additive only; no existing table, row, key or checksum touched):

- `strategy_versions(id, task_id → tasks ON DELETE CASCADE, version, status, strategy JSONB, intel_digest, summary, reason, created_by, created_at, UNIQUE(task_id, version))`
- `strategy_decisions(id, task_id → tasks ON DELETE CASCADE, version, kind, detail JSONB, reason, created_by, created_at)`
- indexes on `(task_id, version DESC)` and `(task_id, id DESC)`.

Rules:

- versions are append-only; `SaveStrategyVersion` rejects a duplicate `(task_id, version)`;
- lifecycle transitions update only the `status` column of the latest version;
- the status column is authoritative when a version is decoded, so a stale JSON copy cannot roll back a pause/cancel;
- decision kinds observed: `generated`, `reassessed`, `paused`, `active` (resume), `cancelled`, `completed`, `approved`, `rejected`, `refused`, `enrichment_rejected`;
- all reads are task-scoped and bounded (versions: default 20, max 100; decisions: default 50, max 200);
- deleting a task cascades its strategy rows, matching existing task-deletion semantics.

---

## 12. Server adapter (`server/strategy.go`)

- `strategyInput` reads the same rows the rest of the platform uses: `Assets().QueryByTask` (limit shared with the advanced plan), findings page (200), latest completed retest verdict per finding, tool runs (200, oldest-first for the decision window).
- `advProfileFromIntel` maps profile values to the Milestone A `TargetProfile`, so the strategy plan and the `advanced-tools/plan` endpoint agree.
- `buildStrategySnapshot` performs the whole deterministic computation; no writes, no execution.
- `persistStrategy` handles version choice, optional enrichment, validation, save and decision logging under a process mutex.
- `finishAdvancedRun` triggers `reassessStrategyAfterRun` asynchronously after a run ends. It **does not create a strategy** if none exists, and it never dispatches.

Division of responsibility is explicit in the file header comment: pure package decides, adapter loads/persists/exposes, dispatch stays in `admitAdvancedRun`.

---

## 13. Agent surface

`agent/advanced_tool.go` adds four actions to the existing `advanced_tool`:

| Action | Behaviour |
| --- | --- |
| `strategy` | current intelligence, graph, plan, reasoning, strategy, version, next decision (read-only) |
| `strategy_refresh` | deterministic reassessment; appends a version only if evidence changed; never calls the LLM, never dispatches |
| `strategy_next` | the decision alone (`run`/`await_approval`/`paused`/`stop` with budget/depth left); if no strategy exists it returns a stop decision telling the agent to refresh first |
| `strategy_decisions` | decision log (bounded) |

All four require a task context and degrade gracefully when the runner does not implement `AdvancedStrategyEngine` (older embeddings). Planner and worker share the same tool instance and therefore the same strategy rows. The stored tool schema is upgraded for existing databases without touching bindings or enabled flags.

---

## 14. Dashboard (`/function/strategy`)

One task-scoped page, real backend data only:

- task selector and refresh;
- safety note restating observation-vs-finding, operator-only hydra and gate invariants;
- current strategy: status, version, summary, constraints, next decision with approve/reject for operator-only operations, pause/resume/cancel, validation result, authorization requirements, unresolved questions;
- generation form: budget, depth, retries, time limit, optional enrichment, generate/reassess, rejected-enrichment list;
- target intelligence: property groups with verification, confidence, sources and first/last seen; open questions; findings table (severity, verification, POE, retest, evidence, confidence);
- assessment graph: layered SVG (solid = confirmed, dashed = inferred), legend, relationship table with provenance;
- risk-based priority queue with factors and confirmed/theoretical labels;
- reasoning panel: summary, narrative, next test, exposed surface, techniques, missing evidence, change triggers, untested areas;
- objectives with expected evidence, success criteria and stop conditions;
- planned operations in order plus a collapsible skipped list with reasons;
- version history timeline (status, time, author, reason) and decision log table.

Approval buttons only record a decision; they never execute. There are no client-side simulations or mock rows.

---

## 15. Security invariants (unchanged, re-asserted)

- Target Gate, scope, egress and authorization checks remain mandatory for every dispatch; the strategy engine has no execution path.
- Hydra remains operator-only (`AgentAllowed=false`, `RequiresAuthorization=true`) and cannot be selected, validated or enriched into an executable plan. Approval records a decision only.
- Masscan reports its privilege requirement; no capability is granted automatically.
- Metasploit, Sliver, Empire, RouterSploit and Starkiller keep version/status-only operation sets.
- Credentials are never loaded into the profile (only auth *type* or the presence of a credential).
- LLM input contains only recorded facts; no secrets; enrichment is validated and rejection is recorded.
- Task ownership is preserved: every strategy route and agent action is task-scoped.
- Migrations remain append-only and checksummed; `0014` is additive.
- Deferred issues F1 (spawned-task gate), F2 (MCP private-address) and F3 (Windows evidence fsync) were not modified.
