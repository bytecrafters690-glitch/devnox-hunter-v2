# AI engine safeguards and budgets (Phase 8)

This phase hardens the boundary between the language model and the states that
matter to a pentest: what a finding may contain, what a tool call may carry, and
how much a campaign is allowed to spend. In every case the model proposes and
deterministic code decides; nothing here trusts model output to be well formed,
well intentioned or affordable.

Scope: `agent/`, `db/`, `server/`. No schema change, no new dependency, no new
network path, no change to any existing tool contract.

## 1. Deterministic finding admission

`db/finding_validate.go` adds `NormalizeFindingInput`, called at the top of
`db.RecordFindingTx` — the single choke point used by both finding write paths
(`evidence.Store.Record` and `ExplorationStore.RecordFinding`, and therefore
`report_finding`).

| Field | Rule |
|---|---|
| `Summary` | required after trim, ≤ 8,000 bytes |
| `Severity` | required; case-folded to exactly `critical`, `high`, `medium`, `low` |
| `VulnClass` | optional (legacy rows and fixture callers omit it); trimmed, ≤ 200 bytes |
| `Name` | trimmed, ≤ 500 bytes |
| `Evidence` | ≤ 1 MiB |
| `Counterevidence`, `ConfidenceRationale` | trimmed, ≤ 16,000 bytes each |
| every text field | NUL bytes rejected |

The normalizer rewrites the same struct that is inserted, so the stored row is
normalized, not merely checked: the short text fields are trimmed, the severity
is folded to lowercase, and evidence text is deliberately left byte-exact
(leading/trailing whitespace in command output is data). A rejected input
returns an error wrapping `db.ErrFindingRejected` that names the offending
field; the tool handler turns it into an ordinary tool error and the finding is
not written.

`db.AddFinding` (the low-level insert used by fixtures and legacy code) carries
a comment stating that admission happens on the reporting path in
`RecordFindingTx`; it was deliberately not gated, because existing PostgreSQL
fixtures insert sparse rows and the production path never calls it.

Consequence: a model can no longer admit a finding with an invented severity, an
empty summary, a megabyte of evidence or control characters. The severity
vocabulary is now a closed set enforced by code, not by prompt text.

## 2. Tool-argument guard

`agent/tool_input_guard.go` adds `validateToolInput`, called by
`guardedTool.Call` (`agent/assembly.go`) before the handler runs. The guard
wraps every tool an agent can reach: domain, SDK, MCP and skill.

Why it exists: the Norma harness validates each tool's `InputSchema`, but its
`required`/`enum` reader (`toStrings`) only accepts the JSON-decoded `[]any`
form, while DEVNOX HUNTER's `obj()` helper stores these lists as `[]string`. The result
was that every DEVNOX HUNTER tool's advertised required/enum contract was silently
unenforced. The SDK also imposes no size cap.

Checks, in order:

1. the argument blob is ≤ 4 MiB (`maxToolInputBytes`);
2. it is valid JSON (empty input is treated as `{}`; a tool with no schema
   passes through);
3. the root is a single JSON object;
4. every name in the schema's `required` list is present — both `[]string` and
   `[]any` forms are read;
5. every declared top-level string `enum` contains the supplied value, and the
   error lists the allowed values.

Unknown properties stay tolerated, matching the SDK, because models routinely
emit stray fields and discarding a good call over one is worse than ignoring
it. Non-string values are left to the SDK's type checking.

The check runs inside the same `defer recover()` as the existing panic guard,
so a malformed call now returns a readable tool error instead of reaching a
handler that assumed its contract held. No DEVNOX HUNTER tool opts out with
`RawInput`; a repo-wide search finds no such registration.

## 3. Hard campaign spend limit

Existing budget enforcement (Phase 0 baseline work in `agent/budget.go`) stops
dispatching new workers when the remaining task budget reaches the wrap-up
reserve, clamps worker turns, and blocks non-write-back tools inside an
exhausted intent. Those checks live at round and tool boundaries; calls the
round never sees (harness retries, compaction, a worker that started before
the ledger emptied) could still reach the provider.

`agent/budget_provider.go` adds the last line:

- `BudgetLedger.TaskRemaining()` reports the task-level remaining budget
  *without* deducting the wrap-up reserve; the reserve exists precisely so the
  forced wrap-up can still run, so only zero remaining is a hard stop.
- `WithTaskBudget(p, ledger)` wraps an `llm.Provider`. Before any transport it
  refuses a call with `ErrTaskBudgetExhausted` when the ledger has no tokens or
  no turns left, and clamps a set `MaxTokens` down to the tokens left. An
  unset `MaxTokens` (provider default) is not set, because the next call's
  check still bounds total spend.
- The wrapper returns the provider unchanged when the ledger is nil (no budget
  configured) or the task level is unlimited, so default behavior is exactly
  the old behavior.

Wiring (`server/task_llm.go`, `agentsForTask`): one ledger from
`Engine.budgetFor(t.ID)` wraps the worker runtime, the planner runtime and the
planner's compactor (compaction spend is counted in `llm_usage` too). The
interactive main agent and the goal agent are not wrapped: their calls are not
part of `TaskLLMSpend`'s metered set (`planner`, `worker`, `judge`,
`compactor`), so a campaign cap that does not count their spend must not refuse
them.

`server/engine.go` `retryableWorkerModelError` now excludes the sentinel, like
`ErrNoaBudget`: the refusal is deterministic and never reached the provider, so
replaying the intent would only fail the same way.

Semantics worth stating plainly:

- A call already in flight when the budget crosses zero still completes; the
  cap is enforced at each next call, so overshoot is bounded by one call per
  concurrently running agent, not unbounded.
- Tokens are counted as `input + output` per metered call, matching
  `llm_usage` and `TaskLLMSpend`, including the restore after a restart.
- Budgets are configured only through `ARTEX_TASK_BUDGET_{TOKENS,TURNS}` and
  `ARTEX_INTENT_BUDGET_{TOKENS,TURNS}`; unset means unlimited.

## 4. Deterministic selection (already in place, cited for the audit)

The phase brief asks that selection remain deterministic authority. These
mechanisms predate this phase and are covered by tests; none relies on a model
to break ties:

| Decision | Mechanism | Test |
|---|---|---|
| which intent a worker claims | `ORDER BY priority DESC, id ASC` claim | `db/intent_claim_test.go` (5 tests) |
| which tools are offered when RAG is on | BM25, ties by tool name | `TestToolRAGDeterministic` |
| attack-graph nodes/edges | stable build over stored rows | `attackgraph.TestDeterministicBuild` |
| remediation plan order | fixed stage/severity ordering | `remediation.TestPlanIsDeterministic` |
| CVE verdicts | version compare and alias rules | `cvekb.TestLookupIsDeterministic` |
| provider failover | ordered chain + circuit breaker | `server/task_llm_test.go` |
| verification verdicts | probe result → status mapping in code | `verification.TestRefusedIsNotATargetVerdict` |

## 5. Tests

All run on this Windows host without PostgreSQL; database-dependent tests skip
when `ARTEX_PG_DSN` is unset, and none of the tests below needs it.

| Suite | Tests |
|---|---|
| `db` — `TestNormalizeFindingInput*` | 6: accept/fold, severity accept+reject sets, summary required, legacy empty vulnclass, per-field bounds, NUL rejection |
| `agent` — `TestTaskBudget*`, `TestWithTaskBudget*`, `TestTaskRemaining*` | 7: passthrough (nil ledger, intent-only), remaining counts calls and ignores reserve, clamp to remaining, keep smaller cap, token refusal (Complete + Stream, no transport), turn refusal, Stream clamp/forward |
| `agent` — `TestToolInputGuard*`, `TestRequiredNamesHandlesBothForms` | 8: valid call, missing required, unknown enum, non-object roots, oversize, unknown properties tolerated, empty input without required, both required-list forms |

Observed results are recorded in `TEST_RESULTS.md` (section 23) and the
repository-wide run therein shows only the three pre-existing environment
failures (Windows symlink privilege, python stub, POSIX path).

## 6. Limitations

- There is still no runtime spend cap in EUR. `usage` aggregation reports cost
  per profile; the hard cap is token/turn based.
- The quota/`cost` dimension is not metered as money, only as tokens.
- The interactive main agent can still spend outside the campaign budget by
  design; it is human-driven and its usage is tracked but not in the task
  ledger.
- Budgets remain environment-only (no UI editing), unchanged from the baseline.
- The in-flight overshoot documented in §3 is bounded but not zero.
- Tool-argument validation covers required presence, top-level string enums and
  size/type shape. Nested enum enforcement and deep type checking remain the
  SDK's responsibility.
