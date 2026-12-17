# Phase 5 — Smart fix planner

Status: implemented and verified on this host (unit and agent tests run; there
is no new database code and no database test to skip).

The planner answers four questions from recorded data only:

1. What should be fixed first?
2. Why — which attack paths does that fix close, and how valuable are they?
3. Does fixing it depend on another fix (upstream exposure)?
4. Was a previously attempted fix verified by evidence?

It recommends; it never certifies. A fix is reported as verified **only** by a
completed retest verdict of `fixed`. The model cannot set that state, and no
fix is claimed because a diff or a model response says so.

## 1. Inputs and reuse

No new tables or persistence. `remediation.Plan` consumes:

| Input | Source |
| --- | --- |
| Findings | `db.AttackGraphInput` (same loader as Phase 4): class, name, severity, verification, disposition, POE, asset ids, latest completed retest verdict |
| Assets | same loader: id, type, domain/URL/app name for labels |
| Attack paths | `attackgraph.Build` over the same recorded facts |

The planner does not re-derive topology. It reuses the Phase 4 graph, so the
path ranks, scores and compromised/hypothesis flags in the plan are the same
numbers the attack-graph tool reports.

## 2. Root-cause grouping

Findings are grouped deterministically by `(fix kind, root cause)` derived from
a fixed rule table matched against the lower-cased vuln class and name — never
from model output. Examples:

| Class/name contains | Kind | Root cause |
| --- | --- | --- |
| `sql` | `code_fix` | SQL injection |
| `xss`, `cross-site scripting` | `code_fix` | Cross-site scripting |
| `command injection`, `rce`, `code execution` | `code_fix` | Command/code execution |
| `ssrf` | `config_fix` | Server-side request forgery |
| `traversal`, `lfi`, `file inclusion` | `code_fix` | Path traversal / file inclusion |
| `idor`, `access control`, `authorization`, `privilege` | `code_fix` | Broken access control |
| `auth`, `session`, `jwt`, `login` | `config_fix` | Authentication/session weakness |
| `secret`, `credential`, `api key`, `token`, `private key` | `credential_rotation` | Exposed credential/secret |
| `dependency`, `cve-`, `library`, `package` | `dependency_update` | Vulnerable dependency |
| `tls`, `ssl`, `certificate`, `cipher`, `crypto` | `config_fix` | Weak transport/crypto configuration |
| `misconfig`, `exposed`, `debug`, `directory listing` | `config_fix` | Security misconfiguration |

An unknown class still produces a `verify_and_fix` action: apply vendor
guidance and retest with the recorded evidence. Guidance is generic and
non-destructive — it contains no exploit payload, no invented patch version and
no vendor claim that was not recorded.

Same-class findings on several assets merge into one action that lists all of
them, which is what makes a single fix a choke point.

## 3. Choke points and weighted coverage

Each action closes every attack path that uses any of its findings. Selection is
greedy over **not-yet-covered** paths:

```text
weight(path) = path score × 2   if the path is compromised
             = path score       if the path is a hypothesis
```

Compromised paths weigh twice as much because closing them removes a
proven route rather than a precaution. Ties break by compromised path count,
then by action id. The loop repeats until every action is ordered, so
zero-coverage actions appear last.

`choke_points` in the summary counts actions closing more than one path. Each
action reports `paths_closed` (1-based ranks identical to the attack-graph
output), `compromised_paths_closed`, `hypothesis_paths_closed`, and
`contextual_risk` (the sum of the path scores it closes).

## 4. Dependency ordering

Within each attack path, an action whose affected asset sits nearer the entry
is a **prerequisite** of an action further down the same path. Execution order
is a dependency-respecting greedy pass:

1. Consider only actions whose prerequisites are already ordered.
2. Among those, take the highest incremental weighted coverage.
3. Break ties by compromised coverage, then by action id.

The rule is containment-first: restore control at the upstream exposure before
cleaning deeper assets, so a fixed downstream asset is not immediately
re-compromised through the route that is still open. Overlapping paths can in
theory create a prerequisite cycle; the fallback picks the remaining action
with the smallest id so the plan is always complete and deterministic.

`order` is the answer to "what to fix first". Every later action's `why`
contains the coverage that justified its position.

## 5. Retest status — the only fix verification

| Status | Meaning |
| --- | --- |
| `verified_fixed` | every finding in the action has a latest **completed** retest verdict `fixed` |
| `regressed` | a latest completed retest verdict is `reproduced` — a fix was attempted and did not hold |
| `retest_inconclusive` | the latest completed retest was inconclusive |
| `pending_retest` | no completed retest, or a mix that is not fully fixed |

- `verification_status = verified` means the vulnerability is confirmed, **not**
  that a fix works. It never yields `verified_fixed`.
- A finding marked fixed in free text or by a model is still
  `pending_retest` until the verification engine records the verdict.
- Disposed findings (`false_positive`, `duplicate`, `ignored`) need no fix and
  are listed under `skipped` with a reason when requested.

Because attack-graph paths exclude retest-fixed findings, an action that closes
zero paths and reports `verified_fixed` is the planner saying "this was fixed
and is no longer part of an open route".

## 6. Agent tool

`fix_plan` (`agent/fix_plan_tool.go`) is read-only and seeded for `planner`,
`mainagent` and `pentest` (not `worker`). It is in the interception no-target
list: its only input is an id.

| Argument | Default | Notes |
| --- | --- | --- |
| `task_id` | current task | required outside a task |
| `max_items` | 20 | capped at 100; truncation is reported |
| `include_skipped` | false | list disposed findings with reasons |

The result contains the summary, ordered actions, optional skipped list,
`uncovered_paths` (when truncation or missing coverage leaves a path unclosed),
and notes that restate the retest authority and the hypothesis caveat.

## 7. Report integration

The Markdown report (`GET /api/report`) now renders an ordered **Remediation
plan** section after the findings: per action the severity, retest status, the
paths it closes, its findings/assets, the deterministic why and the guidance.
The plan is built on demand from the same recorded facts; a planner failure is
logged and leaves the report otherwise unchanged, so analytics can never block
or falsify the deliverable. The section appears only when a plan was produced
(`Input.FixPlan != nil`), so reports generated without PostgreSQL keep their
previous shape.

## 8. Non-goals

- No automatic patch application, code change or traffic.
- No generated exploit or PoC.
- No version/vendor invention; guidance is generic.
- No fix verification from model output, diffs or free text.
- No new database table or migration.

## 8. Tests (run, passed)

```text
go test ./remediation/ -count=1 -v
→ ok  github.com/Autumn-27/artex/remediation   (9 test functions PASS)

go test ./agent/ -run 'TestFixPlan|TestDomainToolsDeclareNoTarget' -count=1
→ ok  github.com/Autumn-27/artex/agent        PASS

go test ./report/ -run TestMarkdownRemediationPlan -count=1
→ ok  github.com/Autumn-27/artex/report       PASS
```

| Test | Property |
| --- | --- |
| `TestPlanPicksChokePointByWeightedCoverage` | SQLi group (18+1) ordered before XSS (16); both paths reported; choke point counted |
| `TestRootCauseGroupingMergesSameClass` | two SQLi findings on two assets → one code_fix action, both assets, highest severity, parameterized-query guidance |
| `TestRetestIsTheOnlyFixVerification` | fixed → verified; reproduced → regressed; inconclusive; no retest → pending |
| `TestDisposedFindingsAreSkipped` | false-positive/duplicate/ignored produce no actions, each with a reason |
| `TestDependencyOrdersUpstreamFixFirst` | upstream XSS action ordered before the deeper, lexicographically earlier command-injection action |
| `TestMaxItemsTruncatesAndListsUncovered` | `max_items:1` truncates, sets `truncated`, lists the uncovered path and a note |
| `TestUnknownClassStillGetsAVerifyAndFixAction` | unknown class gets generic guidance and no invented CVE |
| `TestPlanIsDeterministic` | identical input → deep-equal result |
| `TestEmptyPlan` | empty input → empty result |

Agent tests: seed bindings and description/schema; SQLi group first with
compromised coverage, XSS group closes a hypothesis path; both
`pending_retest`; the disposed finding is skipped only when requested; no
`verified_fixed` is claimed; cross-task `task_id`; task requirement outside a
task; unavailable-store error.

Two defects were caught by these tests before completion: actions were returned
in grouping-key order rather than plan order (fixed by sorting by `order`
before truncation), and referenced asset ids were dropped when no asset row was
supplied (fixed by keeping every referenced id while labelling only known
rows).

## 9. Files

| File | Role |
| --- | --- |
| `remediation/remediation.go` | classification table, grouping, weighted coverage, dependency ordering, retest status |
| `remediation/remediation_test.go` | package tests listed above |
| `agent/fix_plan_tool.go` | `fix_plan` agent tool |
| `agent/fix_plan_tool_test.go` | tool wiring and behaviour tests |
| `agent/attack_graph_tool.go` | shared read-only `graphInput` helper |
| `agent/tools.go`, `agent/tools_insert.go`, `agent/toolcatalog.go` | registration |
| `intercept/target_extract.go` | no-target whitelist entry |
| `report/report.go`, `report/report_test.go` | optional remediation section |
| `server/server.go` | builds the plan on demand for `GET /api/report` |
