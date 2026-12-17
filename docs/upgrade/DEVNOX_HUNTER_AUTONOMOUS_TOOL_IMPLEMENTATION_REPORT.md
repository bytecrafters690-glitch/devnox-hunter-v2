# DEVNOX HUNTER — Autonomous Tool Selection & Adaptive Chaining: Implementation Report

Date: 2026-11-21
Baseline: working tree with the 14-tool `advtool` registry and the generic
`advanced_tool` agent tool already in place (see the audit).

## 1. Summary

The change adds a **deterministic decision layer** on top of the existing tool
registry. It answers, per task: which installed operations are relevant to the
observed target profile, in what order, why each was chosen, which were skipped
and why, how much chain depth/budget remains, and what to do next. It never
executes a tool and never bypasses the existing admission path.

Implementation is deliberately small:

| File | Change |
|---|---|
| [advtool/plan.go](../../advtool/plan.go) (new) | Pure planning engine: `TargetProfile`, `RunRecord`, `ChainPlan`, `BuildPlan` |
| [advtool/plan_test.go](../../advtool/plan_test.go) (new) | 9 deterministic unit tests |
| [server/advanced_plan.go](../../server/advanced_plan.go) (new) | Profile derivation from assets, history read, `AdvancedPlan`/`AdvancedHistory`, GET handler, one-time schema upgrade |
| [server/server.go:873](../../server/server.go#L873) | `GET /api/tasks/{id}/advanced-tools/plan` |
| [server/orchestration.go:579](../../server/orchestration.go#L579) | Seeds `plan`/`history` actions into existing DBs |
| [agent/advanced_tool.go:30](../../agent/advanced_tool.go#L30) | `AdvancedChainPlanner` optional interface; `plan` / `history` actions; updated description |
| [web/src/lib/types.ts:2311](../../web/src/lib/types.ts#L2311) | `AdvancedChainPlan` and related types |
| [web/src/lib/api.ts:1623](../../web/src/lib/api.ts#L1623) | `advancedPlan(taskId)` |
| [web/src/app/(main)/system/advanced-tools/page.tsx:560](../../web/src/app/%28main%29/system/advanced-tools/page.tsx#L560) | "Autonomous chain" panel |

No other registry, runner, admission, gate, DB migration or agent-loop file was
modified.

## 2. Decision engine (`advtool.BuildPlan`)

`BuildPlan` is a pure function of `(TargetProfile, []RunRecord, PlanOptions)` —
the same inputs always yield the same plan (except the timestamp), which is what
makes the chain auditable and testable.

### 2.1 Inputs

- **TargetProfile** ([plan.go:17](../../advtool/plan.go#L17)):
  `target`, `kinds` (`web_app`, `api`, `network_service`, `binary`,
  `dependency`, `host`, `mobile_app`, `auth`), `technologies`, `services`,
  `endpoints`. All optional; an empty profile produces an explicit "no signal"
  plan instead of a guess.
- **RunRecord** ([plan.go:26](../../advtool/plan.go#L26)):
  the persisted `tool_runs` row reduced to tool, operation, target, status.
- **PlanOptions**: `Budget` (default 5 selected operations) and `MaxDepth`
  (default 8 executions), [plan.go:77](../../advtool/plan.go#L77).

### 2.2 Relevance rules

The rule table is explicit, not a learned score
([plan.go:194](../../advtool/plan.go#L194)):

| Signal | Operation | Score | Phase |
|---|---|---|---|
| dependency kind / manifest | `osv_scanner/scan` | 90 | dependencies |
| binary/firmware/artifact | `ghidra/analyze` | 90 | binary |
| API kind | `kiterunner/brute` | 82 | discovery |
| API technology | `kiterunner/brute` | 78 | discovery |
| web/API/TLS kind | `nuclei_templates/scan` | 80 | scan |
| web technology | `nuclei_templates/scan` | 78 | scan |
| HTTPS endpoint | `testssl/scan` | 74 | tls |
| web surface (no HTTPS) | `testssl/scan` | 64 | tls |
| jwt/session technology | `jwt_tool/decode` | 70 | token |
| auth kind (no tech) | `jwt_tool/decode` | 62 | token |
| network host/service kind | `masscan/scan` | 62 | network |
| services present | `masscan/scan` | 58 | network |
| credential-bearing services | `hydra/attack` | 50 | network (reported operator-only) |
| auth kind (no services) | `hydra/attack` | 48 | network (reported operator-only) |

Status/support operations (`nuclei list`, `seclists list/wordlist`,
`jwt_tool/crack`, metasploit/routersploit/sliver/empire/starkiller status) are
never selected; they are reported with a precise reason. Tools that match no
rule get one compact `not_relevant` entry so the operator can see the tool was
considered.

### 2.3 Ranking and state rules

Ordering is score descending, then phase rank (discovery → scan → tls → token →
dependencies → binary → network), then tool ID. History modifies candidacy
([plan.go:381](../../advtool/plan.go#L381)):

- `queued`/`running` → skipped ("result is not in yet").
- `completed` → skipped ("already completed").
- one failure → score −30 with a "review the failure first" reason.
- two or more failures → skipped ("operator review required").
- depth ≥ max depth → stop reason, everything skipped.
- more candidates than budget → lowest-ranked extras skipped with "selection budget reached".

### 2.4 Outputs

`ChainPlan` carries the profile, ordered `selected`, `skipped`, `depth`,
`max_depth`, `budget`, `executed`, `stop_reason`, `guidance`, `next`. Selection
statuses are `selected`, `skipped`, `blocked`, `operator_only`,
`not_relevant`.

Planning is policy-aware but not policy-enforcing: it marks hydra
`operator_only` and masscan `blocked` because the admission path would refuse
them, but it does not grant or deny anything itself.

## 3. Server integration

- **Profile derivation** ([server/advanced_plan.go:44](../../server/advanced_plan.go#L44)):
  reads the task's asset graph (`Assets().QueryByTask`, limit 1000), infers
  kinds from asset type, services from `service_type`/`open_ports`/well-known
  ports, and API kind from `/api` URLs or API technologies. An agent-supplied
  profile only **adds** signals; it cannot remove what the graph holds.
- **History** ([server/advanced_plan.go:192](../../server/advanced_plan.go#L192)):
  `ListToolRuns` is returned newest-first by the DB layer; the server reverses
  it so the last target wins, then maps it to `[]advtool.RunRecord`.
- **Agent capability** ([server/advanced_plan.go:213](../../server/advanced_plan.go#L213)):
  `AdvancedPlan` and `AdvancedHistory` satisfy `agent.AdvancedChainPlanner`.
  The server already implements the base `AdvancedToolRunner`, so
  `wk.SetAdvancedRunner(s)` / `pl.SetAdvancedRunner(s)` wire both without new
  plumbing.
- **Dashboard endpoint** ([server/advanced_plan.go:243](../../server/advanced_plan.go#L243)):
  `GET /api/tasks/{id}/advanced-tools/plan` returns `{"plan": …}` for an
  existing task and 404 otherwise. It is task-scoped, authenticated and
  read-only.

### 3.1 Existing-database upgrade

`SeedTool` is first-insert only, so an old database would keep the old
`advanced_tool` schema. `seedAdvancedToolPlanActions`
([server/advanced_plan.go:261](../../server/advanced_plan.go#L261))
runs a guarded `UPDATE tools … WHERE key='advanced_tool' AND system AND NOT (… ? 'plan')`
that:

- adds `plan`/`history` to the action enum and `profile` to the schema,
- appends the chaining documentation to the description once,
- never touches bindings, enabled flags, config, other schema properties or
  any other row,
- is idempotent (second startup is a no-op).

No table, column, index, key, migration or checksum is altered.

## 4. Agent contract and the adaptive loop

`advanced_tool` now accepts `list | health | run | plan | history`
([agent/advanced_tool.go:70](../../agent/advanced_tool.go#L70)).
The description states the loop explicitly:

```
observe assets/results → action=plan → action=run the first selected operation
→ action=plan again with the new evidence
```

`plan` and `history` require a task context and return a clear error if the
optional planner interface or task ID is missing. `run` keeps every previous
refusal: an operation with `AgentAllowed=false` or
`RequiresAuthorization=true` is rejected before the runner is called
([agent/advanced_tool.go:142](../../agent/advanced_tool.go#L142)).

Because the planner and workers receive the same server capability and the
history is read from the shared `tool_runs` table, both agents see one history:
a run dispatched by a worker is immediately "already completed" in the
planner's next plan, and vice versa.

The next tool is chosen from the plan produced from **actual persisted
results**, not from a hard-coded tool order. The engine encodes only rules and
ranking; the profile and the decision to re-plan are supplied by the model and
the operator-visible state.

## 5. Frontend

The Advanced Tools page gains an "Autonomous chain" card
([page.tsx:560](../../web/src/app/%28main%29/system/advanced-tools/page.tsx#L560)) that is scoped to the existing
task selector. It shows:

- observed profile chips (kinds, technologies, services, endpoints) or an
  explicit "no signals yet" message;
- executed/depth and selected/budget counters plus the plan timestamp;
- stop reason (amber) and the next action/guidance;
- planned tools in order with phase, score, reasons, prior-run marker,
  authorization/privilege requirements;
- a collapsed "Skipped tools (n)" list with each status and reason;
- operator controls: **Pause/Resume** via the existing
  `POST /api/tasks/{id}/control`, **Cancel active runs** via the existing
  per-run cancel endpoint, and Refresh.

When any run is queued/running the page refreshes both the run list and the
plan every 3 seconds, so the next decision visibly changes as results land. The
panel is read-only with respect to tool execution: it never starts a run.

The plan API types and helper live in `types.ts` / `api.ts`; every new literal
UI string was added to `web/src/i18n/locales/tr.json`.

## 6. Preservation of security controls

| Control | Status |
|---|---|
| Target gate, scope, block rules, pins, egress | Unchanged; plan never executes, and every dispatch still uses `admitAdvancedRun` → `advGatePrecheck` |
| Hydra explicit authorization | Unchanged; additionally never selected by the plan |
| `AgentAllowed=false` operations | Still refused twice: by the agent tool and by `RunAdvancedTool` |
| Network operations require a task | Unchanged |
| No payload/persistence/stealth/exploitation | No such operation was added |
| Operator-only tools remain operator-only | Enforced in admission and reported in the plan |
| PostgreSQL data | No destructive change; only a guarded JSONB schema update |

## 7. Capability classification

**Implemented and wired**
- Deterministic scoring, ordering, skip reasons, duplicate avoidance, retry
  policy, budget/depth caps and stop reasons.
- Profile derivation from the asset graph plus agent refinement.
- Task-scoped history shared by planner and worker.
- `plan`/`history` actions, dashboard endpoint, and the chain panel with
  pause/resume/cancel.

**Partially implemented**
- Finding correlation and confidence-based verification remain in the existing
  `report_finding` / `verify_finding` / smart-fix tools; the plan guides the
  agent to them but does not correlate findings itself.
- Profile inference covers the asset types the platform stores; technologies
  the asset graph does not record must be supplied by the agent.
- Budgets are operation count and chain depth, not token/cost budgets.

**Not implemented (intentionally)**
- Automatic dispatch from the plan: execution remains an explicit
  `action=run`, so authorization stays human-visible at the same points.
- Exploit, payload, listener or session operations for metasploit, sliver,
  empire, routersploit or starkiller.
- Any new tool runner; the existing `advtool` runner is reused.

**Unverified in this environment**
- Live execution of each installed binary (no Docker on the host).
- Real-target chaining behaviour against a live web application.
