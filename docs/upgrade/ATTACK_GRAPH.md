# Phase 4 — Exploitability-weighted attack graph

Status: implemented and verified on this host (unit and agent tests run; the
PostgreSQL loader test skips because no database is available here).

The question this layer answers is narrow and deliberate:

> Given only what the platform has already recorded, which **verified** findings
> create the most important routes from an exposed asset to an asset that
> matters?

It is an analytics layer, not a new source of truth. It writes nothing, changes
no verification state, sends no traffic, and cannot manufacture topology from
model text.

## 1. Where the facts come from

No new tables, columns or graph database were introduced. Everything is derived
from rows DEVNOX HUNTER already stores:

| Input | Existing source |
| --- | --- |
| Assets of the task | `assets` joined through `task_asset_links` |
| Assets referenced by a finding but not linked to the task | numeric elements of `findings.asset_ids` |
| Findings | `findings` (name, class, severity, disposition status, `verification_status`, POE, evidence presence) |
| Latest retest verdict | newest `completed` row in `finding_retests` |
| Credentials | `task_credentials` — **id, domain, username, source only; the secret is never selected** |

`db.AttackGraphInput` / `AssetStore.AttackGraphInput` (`db/attack_graph.go`) is
the only database code. It is read-only and capped at 5 000 assets, 2 000
findings and 2 000 credentials before the pure layer applies its own limits.

The existing asset graph and exploration graph remain authoritative for their
own purposes; this package reads their recorded facts, it does not replace them.

## 2. Grounded edges only

An edge exists only when a recorded fact supports it. Free-form finding text,
model guesses and "likely" relationships never create an edge.

| Relation | Fact | From → To | Cost | Confidence |
| --- | --- | --- | --- | --- |
| `contains` | subdomain has `root_domain` | root domain → subdomain | 0.6 | 1.0 |
| `resolves_to` | subdomain `record_type` A/AAAA with `record_value` | subdomain → IP | 0.5 | 1.0 |
| `resolves_to` | subdomain `record_type` CNAME | subdomain → synthetic host | 0.5 | 1.0 |
| `resolves_to` | IP asset `bound_domains` | host → IP | 0.5 | 1.0 |
| `contains` | service host derived from domain/URL | host → service | 0.4 | 1.0 |
| `contains` | endpoint host and matching service on the same host | service → endpoint | 0.3 | 1.0 |
| `contains` | endpoint host with no matching service row | host → endpoint | 0.8 | 1.0 |
| `compromised_by` | finding's `asset_ids` | asset → finding | 0 | 1.0 |
| `stores_credential` | credential domain matches a reached host | host → credential | 0.2 | 1.0 |

A synthetic `host` node is created only for a host named by a URL, CNAME or
credential that has no asset row. When that host also names a root domain in the
recorded data, the root is connected to it so the host is not reported as a
second, unrelated entry point.

Consequences that tests pin down:

- A finding that names an asset not present in the task's recorded assets is
  excluded (no edge can be grounded).
- Speculation is not an edge: two assets with no recorded relationship produce
  exactly one edge — the finding binding — and nothing else.
- App assets have no network-reachability fact, so they are impact-only nodes,
  never entry points.

## 3. Deterministic weights

All weights are constants in `attackgraph/attackgraph.go`; no model output and
no runtime configuration affects them.

Traversal cost (lower is easier):

| Constant | Value | Meaning |
| --- | --- | --- |
| `costRootToHost` | 0.6 | discover a host under a known root |
| `costHostToService` | 0.4 | a service on an already-reached host |
| `costServiceToEndpt` | 0.3 | an endpoint of a known service |
| `costHostToEndpoint` | 0.8 | endpoint with no service row — costlier inference |
| `costResolve` | 0.5 | DNS/IP binding |
| `costCredential` | 0.2 | stored credential on a reached host |

Confidence:

| State | Value |
| --- | --- |
| recorded fact / credential | 1.0 |
| verified finding | 0.95 |
| retest verdict `reproduced` | 1.0 |
| `not_assessed` | 0.5 |
| unverified / unknown | 0.35 |
| `blocked` | 0.25 |

Impact of a target node:

| Signal | Value |
| --- | --- |
| verified compromise | 4.0 |
| unverified finding's asset (hypothesis only) | 1.5 |
| authenticated service | 7.0 |
| database/cache service (name or well-known port) | 8.5 |
| input-carrying endpoint | 5.0 |
| state-changing endpoint (POST/PUT/PATCH/DELETE) | 5.5 |
| application asset | 4.0 |
| stored credential | 6.5 |

Path score is **contextual risk**, not a CVSS replacement:

```text
score = impact × confidence / (cost + 0.5)
```

The raw finding severity band (CVSS/High/Medium/…) is carried in
`FindingRank.Severity` and shown next to the score. It is never multiplied into
it. A Medium finding on the route to a database outranks a Critical finding on
an unreachable isolated asset, and the output shows both numbers so the reader
can see why.

## 4. Verified means verified — nothing else

`findingVerified` is true only when:

- `verification_status = verified`, or
- the latest **completed** retest verdict is `reproduced`.

Everything else is an unverified hypothesis:

- An unverified finding contributes `hypothesis = true` and confidence 0.35
  (0.5/0.25 for `not_assessed`/`blocked`). It can appear in the hypothesis list
  and in a hypothesis path, and that path is labelled as *not* proof of
  compromise.
- Reachability without any finding is reported as
  `reachable = true, compromised = false, path_index = -1`. Mere presence of a
  route is never called a compromise.

Excluded from the graph entirely, each with a recorded reason:

| Condition | Reason |
| --- | --- |
| `verification_status = false_positive` | verification marked it a false positive |
| disposition `false_positive` / `duplicate` / `ignored` | the recorded disposition |
| latest completed retest `fixed` | the fix was confirmed by retest |
| no linked live asset | no edge can be grounded |

An excluded finding creates no node, no edge, and cannot make any asset
compromised. A retest `reproduced` is the only way a fix status can be
overturned by evidence.

## 5. Paths, ranking and bounded alternatives

- One Dijkstra run per entry point over the grounded graph (cost-ordered, ties
  broken by node key) produces the best route to each impact target.
- Only routes that traverse at least one finding are attack paths. Pure
  reachability appears on `ImpactAsset` instead, so the two are never conflated.
- Paths are capped by `max_paths` (tool default 10, hard cap 50; package default
  120). Compromised paths sort before hypothesis paths; within that, by score,
  then cost, then target/entry key.
- Alternatives are bounded: for the strongest targets the search is repeated
  with one non-first edge of the chosen route banned (the exposed-entry hop is
  kept). At most 3 routes per target, 10 targets. Alternatives stay after the
  primary route.
- Hit any size limit (assets, findings, credentials, entries, impacts, paths,
  hops, nodes, edges) and the result sets `truncated: true` plus a note. It never
  fails silently or pretends the subset is complete.

The result includes: entry points, impact assets with reachability/compromise
state and best cost/confidence, paths with per-hop `via`/cost and the findings
they use, ranked verified findings with a human-readable `why`, hypotheses, and
exclusions.

Output is a deterministic snapshot: inputs are sorted by ID and no timestamps
are emitted, so two runs over unchanged rows are byte-identical.

## 6. Agent tool

`attack_graph` (`agent/attack_graph_tool.go`) is read-only and appears in the
planner and main-agent tool sets and in the pentest seed set; it is not a worker
default. Arguments:

| Argument | Default | Notes |
| --- | --- | --- |
| `task_id` | current task | required outside a task (pentest/auto agents) |
| `max_paths` | 10 | capped at 50 |
| `max_hops` | 16 | capped at 24 |
| `include_excluded` | true | `false` omits the exclusion list |

The tool exists in the interception gate's no-target list: its only input is an
ID, so it is not treated as a network action. It never records a finding and
never changes a verification state.

## 7. Non-goals

- No new graph database and no new source of truth.
- No automatic exploitation and no traffic generation.
- No parsing of finding text into topology.
- No claim that an unverified finding is a compromise.
- No replacement of the existing asset/exploration graphs.
- No CVSS re-scoring: severity is shown raw, contextual score is separate.

## 8. Tests

`attackgraph/attackgraph_test.go` (all PASS on this host):

| Test | Property |
| --- | --- |
| `TestBuildFindsVerifiedAttackPath` | root → subdomain → service → endpoint, 4 steps, cost 1.3, confidence 0.95, score 3.69 |
| `TestCredentialIsAnImpactTarget` | stored credential reachable and compromised through a verified finding |
| `TestVerifiedFindingRanksByPathImportance` | verified finding ranked by its best path |
| `TestUnverifiedFindingIsHypothesisNotCompromise` | hypothesis has a score but never compromise status |
| `TestExcludedFindingsNeverCreateEdges` | false-positive, retest-fixed and orphan findings excluded with reasons; no nodes/edges |
| `TestReachabilityWithoutFindingsIsNotCompromise` | reachable database service, `compromised=false`, `PathIndex=-1` |
| `TestNoEdgeFromSpeculation` | only the recorded finding edge exists |
| `TestAppAssetIsImpactOnlyNotAnEntry` | app nodes are targets, not entry points |
| `TestAlternativesAreBoundedAndDifferent` | alternative routes differ but stay bounded |
| `TestDeterministicBuild` | identical input → deep-equal output |
| `TestLimitsTruncateAndSaySo` | caps set `Truncated` and add notes |
| `TestEmptyInput` | empty input is a valid empty result |
| `TestFindingConfidenceStates` | verified / reproduced / not_assessed / blocked / unverified confidence |
| `TestImpactClassification` | database/auth/endpoint/app impact signals |

`agent/attack_graph_tool_test.go`: seed binding (planner/mainagent/pentest, not
worker), schema/description present, ranked paths + hypotheses + compromised
credential from injected facts, `include_excluded:false` omission, cross-task
`task_id` selection, task requirement outside a task, and unavailable-store
error.

`db/attack_graph_test.go` (`TestAttackGraphInputLoadsTaskFacts`) creates a task,
five assets, a verified finding with evidence, a retest-fixed finding and a
credential with a fake password, then asserts the loader fields, that the
retest-fixed finding is excluded by `Build`, and that only the verified finding
is ranked. It **skips** here via `SkipPGUnavailable` and must run in CI with
`ARTEX_PG_DSN` set — it is not claimed as passing on this host.

Verification commands:

```text
gofmt -l attackgraph agent db intercept          → clean
go build ./...                                   → PASS
go vet ./attackgraph ./agent ./db ./intercept    → PASS
go test ./attackgraph/ ./agent/ ./db/ ./intercept/ -count=1
  → ok attackgraph, ok agent (targeted Phase 4 tests), ok db, ok intercept
```

The full-suite results and the known environment failures are recorded in
`docs/upgrade/TEST_RESULTS.md §15`.

## 9. Files

| File | Role |
| --- | --- |
| `attackgraph/attackgraph.go` | model, limits, grounded builder, verification/exclusion/impact rules |
| `attackgraph/paths.go` | Dijkstra, candidate scoring, path selection, alternatives, finding ranking |
| `attackgraph/attackgraph_test.go` | package property tests |
| `db/attack_graph.go` | read-only, secret-free task fact loader |
| `db/attack_graph_test.go` | PostgreSQL-gated loader test |
| `agent/attack_graph_tool.go` | `attack_graph` agent tool |
| `agent/attack_graph_tool_test.go` | tool wiring and behaviour tests |
| `agent/tools.go`, `agent/tools_insert.go`, `agent/toolcatalog.go` | tool registration |
| `intercept/target_extract.go` | no-target whitelist entry |
