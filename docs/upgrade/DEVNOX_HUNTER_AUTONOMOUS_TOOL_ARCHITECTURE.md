# DEVNOX HUNTER — Autonomous Tool Selection & Adaptive Chaining: Architecture

Date: 2026-11-21
Status: implemented decision layer over the existing 14-tool registry.
Planning is pure and read-only; execution remains the existing admission path.

## 1. Component map

```
                     ┌──────────────────────────────┐
                     │        Task asset graph      │
                     │  assets(table): type, tech,  │
                     │  service_type, open_ports,   │
                     │  url, auth                   │
                     └──────────────┬───────────────┘
                                    │ derivedTargetProfile()
Agent profile (optional) ───────────┤
                                    ▼
                     ┌──────────────────────────────┐
                     │   TargetProfile (merged)     │
                     └──────────────┬───────────────┘
                                    │
tool_runs (shared history) ─────────┤ advancedRunHistory()
                                    ▼
                     ┌──────────────────────────────┐
                     │  advtool.BuildPlan (pure)    │
                     │  rules → scores → order →    │
                     │  history → budget/depth      │
                     └──────────────┬───────────────┘
                                    │ ChainPlan
              ┌─────────────────────┴─────────────────────┐
              ▼                                           ▼
   advanced_tool action=plan/history          GET /api/tasks/{id}/advanced-tools/plan
   (planner, worker, main agent)                        │
              │                                          ▼
              │                              Dashboard "Autonomous chain" panel
              │                              (read-only, pause/cancel via existing APIs)
              ▼
   advanced_tool action=run
              │
              ▼
   admitAdvancedRun ── policy ── target gate/scope ── dedup ── advtool runner
              │
              ▼
   tool_runs (result = observation, not a finding)
```

## 2. Layers and responsibilities

| Layer | File | Responsibility | Executes? |
|---|---|---|---|
| Registry | `advtool/registry.go` | Static tool/operation metadata and policy flags | No |
| Planner | `advtool/plan.go` | Score, order, skip, de-duplicate, bound depth/budget | **No** |
| Server adapter | `server/advanced_plan.go` | Derive profile, read history, expose plan/history | No |
| Agent tool | `agent/advanced_tool.go` | Model-facing `list/health/run/plan/history` | Only via runner |
| Admission | `server/advanced_tools.go` | Enabled, authorization, target gate, dedup, persist, launch | Yes |
| Runner | `advtool/run.go`, `resolve.go`, `parse.go` | Binary invocation, timeout, parsing, redaction | Yes |
| UI | `web/src/app/(main)/system/advanced-tools/page.tsx` | Display plan and operator controls | No |

The planner has **no import of the server, DB or runner**; it only knows the
registry types. This keeps it deterministic and unit-testable and makes it
impossible for planning to execute anything.

## 3. Profile model

`TargetProfile { target, kinds[], technologies[], services[], endpoints[] }`.

Derivation from assets:

| Asset evidence | Inferred signal |
|---|---|
| `type=service` or `endpoint` | `kind=web_app`; `endpoint=URL`; `service=service_type` |
| URL contains `/api` or technology is api/rest/graphql/grpc/soap/openapi/swagger | `kind=api` |
| `type=ip` + `open_ports` | `kind=network_service`; services from `service` or well-known ports (22 ssh, 21 ftp, 23 telnet, 25/587 smtp, 80 http, 443 https, 445 smb, 3306 mysql, 3389 rdp, 5432 postgres, 389 ldap, 636 ldaps) |
| any asset with auth | `kind=auth` |
| `type=subdomain`/`root_domain` | `kind=host` |
| `type=app` | `kind=mobile_app` |

Agent-supplied profiles are merged (union) on top; they can add but never
remove a derived signal. Lists are trimmed, de-duplicated case-insensitively,
and sorted for deterministic output.

## 4. Decision algorithm

```
BuildPlan(profile, history, {budget=5, maxDepth=8}):

  signals  = normalize(profile)
  index    = group(history) by tool/operation → {completed, running, failed, lastTarget}

  if len(history) ≥ maxDepth:
      return plan{stop: "maximum chain depth reached", all skipped}

  candidates = []
  for tool in registry:
      matched = false
      for operation in tool.operations:
          ev = rules(tool, operation, signals)
          if not ev.matched: continue
          matched = true
          sel = selection(tool, operation, ev.score, ev.phase, ev.reasons)

          if operation.operatorOnly:        skip(status=operator_only)
          elif operation.requiresPrivilege: skip(status=blocked)
          elif index.running > 0:           skip("result is not in yet")
          elif index.completed > 0:         skip("already completed")
          elif index.failed ≥ 2:            skip("operator review required")
          elif index.failed == 1:           score -= 30; add retry reason
          candidates.append(sel)

      if not matched:
          skipped.append(tool, primaryOperation, status=not_relevant)

  sort candidates by (score desc, phase rank, tool id)
  selected = candidates[0:budget]; extras → skipped("selection budget reached")
  set next/guidance; if empty, explain operator/privilege/manual path
```

Phase ranks: discovery 1, scan 2, tls 3, token 4, dependencies 5, binary 6,
network 7. This orders route discovery before scanning, and target-facing work
before artifact analysis.

## 5. The adaptive loop

```
observe (assets, results)
   → action=plan {profile}
   → action=run {tool, operation, input} for the first selected op
   → result persisted in tool_runs (observation)
   → action=plan again (history now excludes/penalizes what was done)
   → … until a stop reason, budget/depth exhaustion, or the operator pauses
   → verified observations are promoted with report_finding / verify_finding
```

The loop is model-driven: the model decides when evidence warrants a re-plan
and supplies newly observed technologies. The engine makes the consequence of
each step deterministic and visible. A worker executing an intent and the
planner choosing the next intent both read the same `tool_runs` table, so the
history is single-source.

## 6. Plan contract

Agent (`advanced_tool action=plan`) and dashboard
(`GET /api/tasks/{id}/advanced-tools/plan`) return the same object:

```json
{
  "profile": {"kinds": ["web_app"], "technologies": ["wordpress"], "services": ["https"], "endpoints": ["https://host/"]},
  "selected": [
    {"tool_id": "nuclei_templates", "tool_name": "Nuclei Templates", "operation": "scan",
     "title": "Template scan", "kind": "network", "phase": "scan", "score": 80, "status": "selected",
     "order": 1, "reasons": ["web/API surface in scope"]}
  ],
  "skipped": [
    {"tool_id": "hydra", "operation": "attack", "status": "operator_only",
     "skip_reason": "operator-only: requires explicit dashboard authorization; an agent can never dispatch it",
     "requires_authorization": true}
  ],
  "depth": 2, "max_depth": 8, "budget": 5, "executed": 2,
  "stop_reason": "", "guidance": "", "next": "nuclei_templates/scan",
  "generated_at": "2026-11-21T20:00:00Z"
}
```

The dashboard endpoint returns `{"plan": {…}}`; the agent tool returns the plan
object directly. Unknown task → 404; invalid supplied profile → 400-class tool
error.

## 7. Security invariants

1. **Planning is not execution.** `advtool/plan.go` imports only `sort`,
   `strings`, `time`; it cannot reach a binary or the network.
2. **Single admission path.** Every run, dashboard or agent, goes through
   `admitAdvancedRun`, which applies enabled → authorization → task requirement
   → target gate/scope → input plan → dedup before persisting.
3. **Target gate unchanged.** `advGatePrecheck` still checks every URL a
   network operation will contact. The plan may rank a host-touching tool, but
   dispatch still requires the gate to pass.
4. **Operator-only stays operator-only.** Hydra is flagged
   `RequiresAuthorization` and `AgentAllowed=false`; the agent tool and
   `RunAdvancedTool` both refuse it, and the plan reports it as
   `operator_only`.
5. **Privilege honesty.** Masscan is ranked only when relevant but is reported
   `blocked` because the executor is unprivileged; there is no attempt to
   escalate.
6. **No new offensive capability.** No exploit, payload, listener, persistence,
   evasion or session operation was added; metasploit/sliver/empire/
   routersploit/starkiller remain status-only.
7. **Data preservation.** The only DB write is a guarded, idempotent JSONB
   schema/description update on the `advanced_tool` row. No destructive
   statement, key change, migration or data deletion.

## 8. Failure handling

| Failure | Behaviour |
|---|---|
| No profile signals | Empty selection, `not_relevant` entries, guidance to run discovery or supply a profile |
| Tool completed | Skipped with "already completed" |
| Tool running/queued | Skipped until the result lands |
| One failure | Ranked lower with a retry-after-review reason |
| Two failures | Skipped; operator review required |
| Depth reached | Stop reason + guidance to review/correlate and raise the limit if desired |
| Budget reached | Lower-ranked extras skipped with the reason |
| Missing task context | Agent `plan`/`history` returns a clear error |
| Planner interface not wired | Agent reports planning unavailable while list/health/run keep working |

## 9. Extension points

- **New tool** — add it to `advtool/registry.go`; add a rule in
  `advtool/plan.go:evaluate`. No server or UI change is required for selection.
- **New signal** — extend `TargetProfile` and `normaliseProfile`; the server's
  asset derivation can map new asset fields to it.
- **Different budgets** — pass `PlanOptions` from `AdvancedPlan`; the defaults
  are 5 selected operations and 8 executions.
- **Finding correlation** — today delegated to `report_finding`,
  `verify_finding` and the smart fix planner; a future engine could read
  findings and lower scores for already-confirmed classes, but that is not
  implemented here.
