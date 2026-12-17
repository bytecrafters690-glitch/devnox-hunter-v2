# DEVNOX HUNTER — Autonomous Tool Selection & Adaptive Chaining: Audit

Date: 2026-11-21
Scope: the existing DEVNOX HUNTER working tree (module `github.com/Autumn-27/artex`).
This document records what the code did **before** this task's changes, with file
evidence. It does not describe the new engine except where it explains a gap.

## 1. What "autonomous tool selection" meant in the baseline

The only path from a model to an advanced tool was the single `advanced_tool`
agent tool ([agent/advanced_tool.go:60](../../agent/advanced_tool.go#L60)).
Its baseline contract:

- `action=list` — catalog of the 14 tools with install/health summary.
- `action=health` — probe one tool.
- `action=run` — dispatch `{tool, operation, input}`.

The tool description embedded a **flat, pre-rendered catalog** built by
`agentAdvancedCatalog()` ([agent/advanced_tool.go:43](../../agent/advanced_tool.go#L43)),
which listed each tool and its agent-allowed operations as text. Selection was
therefore entirely model-driven over an unstructured list:

- No relevance score, no per-tool reasons, no explicit skip list.
- No chain state (depth, budget, executed count, stop reason).
- No read of the task's previous runs inside the tool — the model could see
  prior results only through its own transcript/blackboard, not through a
  deterministic history index.
- No duplicate-execution guard at decision time (deduplication existed only at
  DB admission, below).
- The planner and worker prompts could call `advanced_tool`, but nothing forced
  a plan → run → re-plan loop.

The planner and worker both received the same `AdvancedToolRunner`
([server/task_llm.go:819](../../server/task_llm.go#L819),
[server/task_llm.go:832](../../server/task_llm.go#L832)),
and the `pentest` tool profile bound `advancedTool()`
([agent/toolcatalog.go:64](../../agent/toolcatalog.go#L64)),
so the capability existed; the **decision layer** did not.

## 2. Execution and policy infrastructure that already existed

The audit must not confuse "tool appears in the catalog" with "tool is
operational". The following already existed and was reused unchanged:

| Layer | Evidence | Behaviour |
|---|---|---|
| Registry (14 tools, 20 operations, 5 categories) | [advtool/registry.go:141](../../advtool/registry.go#L141) | Per-operation schema, timeout, `Kind`, `AgentAllowed`, `RequiresAuthorization`, `RequiresPrivilege` |
| Admission order | [server/advanced_tools.go:246](../../server/advanced_tools.go#L246) | tool → operation → enabled → hydra authorize → network-needs-task → target gate/scope → input plan → dedup/persist → launch |
| Target gate for network ops | [server/advanced_tools.go:224](../../server/advanced_tools.go#L224), [server/operations.go:168](../../server/operations.go#L168) | Every concrete URL goes through the task scope, block rules, pin/approval and egress |
| DB dedup | [db/tool_runs.go](../../db/tool_runs.go) | `CreateToolRun` refuses a second active run for the same task/tool/op/input |
| Agent refusal of operator-only ops | [server/advanced_tools.go:694](../../server/advanced_tools.go#L694) | `RunAdvancedTool` refuses `!AgentAllowed || RequiresAuthorization` |
| Run history | `tool_runs` + `ListToolRuns` | Persisted, task-scoped, redacted |
| Observation ≠ finding | tool description and `report_finding` flow | Advanced-tool output must be verified/promoted explicitly |

Live operation of each module was **not** re-verified in this audit (no Docker
on the host); that limitation was already recorded in the toolchain report and
is repeated in the test report.

## 3. Registry capability matrix (agent-dispatchable subset)

| Tool | Operations | Agent-allowed? | Decision notes |
|---|---|---|---|
| nuclei_templates | `scan`, `list` | yes (`list` is status) | Web/API/TLS assessment |
| osv_scanner | `scan` | yes (local) | Dependency manifests |
| seclists | `list`, `wordlist` | yes (support) | Wordlist resolution, never executes |
| kiterunner | `brute` | yes (network) | API route discovery |
| jwt_tool | `decode`, `crack` | yes (token) | Auth token analysis; no active attack modes |
| testssl | `scan` | yes (network) | TLS assessment |
| masscan | `scan` | yes, but `RequiresPrivilege` | Executor runs unprivileged; raw sockets unavailable |
| hydra | `attack` | **no** (`AgentAllowed=false`, `RequiresAuthorization=true`) | Dashboard-only operator action |
| ghidra | `analyze` | yes (local) | Binary/artifact analysis |
| metasploit | `version`, `search` | yes (status) | No exploit/session operation exists |
| routersploit | `version` | yes (status) | No automatic exploitation |
| sliver | `version`, `config_status` | yes (status) | No server/listener/session operation |
| empire | `version`, `api_status` | yes (status) | No listener/stager/agent operation |
| starkiller | `status` | yes (status) | Static GUI, no server module |

## 4. Gap matrix against the task requirements

| Requirement | Baseline status | Evidence |
|---|---|---|
| 1. Autonomous selection with relevance, priorities, skip reasons | **Missing** | Flat catalog text; no score/reason fields |
| 2. Adaptive chaining from actual results | **Missing** | No plan action, no history action, no loop contract |
| 3. Decision engine (dedup, budget, depth, stop, retry) | **Missing at decision layer** | Only DB-level active-run dedup |
| 3. Finding correlation / confidence verification | **Partial via other tools** | `report_finding`, `verify_finding`, smart fix planner exist; not connected to tool selection |
| 4. Use the existing registry/runner, no duplicate runner | **Satisfied** | Single `advtool` runner used by dashboard and agents |
| 5. Safety/authorization unchanged | **Satisfied in baseline** | Admission, gate, hydra/masscan policy |
| 6. Frontend visibility of the chain | **Missing** | Advanced-tools page shows tools and run history only |
| 7. Tests for selection behaviour | **Missing** | No deterministic selection tests |

## 5. Audit conclusion

The baseline could execute every agent-allowed operation safely, but it had no
deterministic, auditable answer to "what should the agent run next, and why".
The implementation (see `DEVNOX_HUNTER_AUTONOMOUS_TOOL_IMPLEMENTATION_REPORT.md`)
adds that answer as a pure, read-only planning layer over the **unchanged**
registry, admission path and policy controls.
