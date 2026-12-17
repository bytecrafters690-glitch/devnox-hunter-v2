# DEVNOX HUNTER — Milestone C Acceptance Matrix

**Date:** 2026-11-22
**Legend:** **PASS** = verified against source and/or a real run; **PARTIAL** = verified with a documented limitation; **FAIL** = defect reproduced; **NOT TESTED** = could not be executed in this environment (reason given).

Statuses reflect what was actually executed in this audit, not prior reports.

---

## A. Preservation and change discipline

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| A1 | No project recreation / architecture rewrite | PASS | Changes are additive helpers, one guard, one derive case, tests, docs |
| A2 | No PostgreSQL reset, volume removal, table drop/truncate | PASS | No such command run; tests use suffixed test DBs |
| A3 | Migration checksums unchanged (`0001`–`0015`) | PASS | DB tests apply/verify migrations; checksums `0013/0014/0015` match |
| A4 | Existing users/tasks/campaigns/findings/evidence/keys preserved | PASS | No destructive SQL; working-data database untouched |
| A5 | No weakening of existing security restrictions | PASS | Boundaries re-verified (§C); registry flags untouched |
| A6 | F1/F2/F3 not modified | PASS | No edits to those code paths; host failures recorded only |

## B. Execution chain

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| B1 | Strategy Decision → Eligibility → Admission → Runner → Completion → Observation → Reassessment → Next Decision in that order | PASS | `server/execution.go:371/504/626/746`; `advanced_tools.go:246/291/338`; decisions at `execution.go:453` |
| B2 | No second execution pipeline | PASS | Four admission call sites, one runner invocation, one finish function |
| B3 | Shared helper for duplicated run→finish lifecycle | PASS | `performAdvancedRun` (`advanced_tools.go:291`), callers unchanged in behaviour |
| B4 | `seclists/list` campaign dispatch is genuine | PASS | `TestExecutionSeclistsListCampaignAndOrdinaryPaths` (real DB, runner, run row, events, checkpoint) |
| B5 | `jwt_tool/decode` campaign dispatch is genuine | PASS | Autonomous + supervised tests through admission/runner with `tool_runs.source='campaign'` |
| B6 | Every dispatch still passes admission and the target gate | PASS | Eligibility + admission + pre-dispatch state re-read; refusals create no run row |

## C. Security boundaries

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| C1 | Autonomous start requires explicit operator authorization | PASS | `execution.go:105`; 400 without `authorize` |
| C2 | Agent cannot start autonomous | PASS | `execution_api.go:429-443`; agent enum has supervised start only |
| C3 | Agent cannot approve operator-only operations | PASS | No approve action in the agent enum (`advanced_tool.go:92`); approve is an operator route |
| C4 | Agent cannot resume operator-authorized autonomy | PASS | **Fixed** (`execution_api.go:468-474`); regression test |
| C5 | Hydra never autonomously dispatched | PASS | Registry `RequiresAuthorization`/`AgentAllowed:false`; eligibility operator-only; test |
| C6 | Approval never bypasses tool authorization | PASS | Campaign admission passes no `Authorize`; operator-only stops before approval |
| C7 | Masscan never auto-elevated | PASS | `RequiresPrivilege`; admission/runner refusal; test |
| C8 | Out-of-scope target never dispatched | PASS | Scope/gate refusal before run creation; tests |
| C9 | Tool output never auto-confirmed as a finding | PASS | Campaign writes no findings; refusal tests assert 0 findings |
| C10 | No credentials/tokens in campaign events/logs | PASS | Events carry ids/reasons/`input_supplied`; input never persisted |
| C11 | Cross-task campaign access denied | PASS | Task-scoped lookup; cross-task test gets 404 |

## D. State, events, limits

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| D1 | Usage counters and completion events consistent | PASS | **Fixed** (`SetCampaignUsageWithEvent`); equality test |
| D2 | Terminal state and terminal event consistent | PASS | **Fixed** (`TransitionExecutionCampaignWithEvent`); immediate-event assertion |
| D3 | Atomicity fixes do not span tool execution | PASS | Tool run outside any transaction |
| D4 | Tests do not hide ordering defects by polling | PASS | Duration/usage tests assert events directly; polling kept only for genuinely separate writes |
| D5 | All ten limits really enforced | PASS (nine) / PARTIAL (parallelism by design) | Boundary tests for 7; live tests for duration and operation timeout; `max_parallel` validated/persisted only |
| D6 | No false parallelism claim | PASS | Documented as reserved; sequential dispatch |
| D7 | Limit stop persists name + reason and dispatches nothing | PASS | Boundary subtests assert zero runs and the limit name |

## E. Startup, recovery, shutdown

| # | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| E1 | Startup order: interrupted jobs → runs → campaigns | PASS | `server/server.go:313-327` |
| E2 | Recovery never redispatches | PASS | `RecoverExecutionCampaigns` only updates state; test asserts zero new runs |
| E3 | No auto-start of any campaign | PASS | Recovery does not launch loops |
| E4 | `running`/`stopping`/`ready` parked; `created` failed | PASS | `db/execution.go:591-651`; ready-parking test is new |
| E5 | Shutdown-vs-recovery documentation resolved | PASS | Architecture §12 explains loop/`Server.Wait`/`mgr.Close` ordering and both safe outcomes |

## F. Build and test evidence

| # | Command / check | Status | Result |
| --- | --- | --- | --- |
| F1 | `go build ./...` | PASS | exit 0 |
| F2 | `go vet ./...` | PASS | exit 0 |
| F3 | `go test ./strategy ./advtool -count=1` | PASS | both `ok` |
| F4 | `go test ./db -count=1 -timeout 900s` | PASS | `ok`, 229.5 s |
| F5 | `go test ./server -run TestExecution -count=1` | PASS | 27/27 top-level tests (see final test report) |
| F6 | Full `./server` suite | PARTIAL | Milestone C execution tests pass; ~18 pre-existing host-only failures (PowerShell, Python alias, Windows fsync, path separators, F1) |
| F7 | `go test -race` | NOT TESTED | `-race requires cgo`; no C compiler on host |
| F8 | Race on execution group | NOT TESTED | same reason |

## G. Frontend

| # | Check | Status | Result |
| --- | --- | --- | --- |
| G1 | `npx tsc --noEmit` | PASS | exit 0 |
| G2 | i18n check (`node scripts/check-i18n.mjs`) | PASS | 3202 literal keys vs 3275 entries, exit 0 |
| G3 | Biome (repo-wide baseline) | PARTIAL | 201 pre-existing errors (nursery/`useSortedClasses`, nested ternaries) across 171 files |
| G4 | Biome on the execution panel | PASS | `execution-campaign-panel.tsx`: 0 errors, 1 warning, 2 infos |
| G5 | `NEXT_EXPORT=1 npx next build` | PASS | exit 0, all routes exported |
| G6 | Frontend script tests (`polling`/`replay`/`upload`) | PASS | 18/18 pass |
| G7 | Browser E2E of the execution panel | NOT TESTED | no embedded UI build / provisioned live stack; not claimed |

## H. Environment-dependent items

| # | Item | Status | Note |
| --- | --- | --- | --- |
| H1 | Docker / compose run | NOT TESTED | `docker` not installed |
| H2 | Live tool execution against a real target | NOT TESTED | no installed tools, no authorized target |
| H3 | Windows Defender interference with test binaries | RESOLVED (harness) | ThreatID 2147735503 on self-copied test binary; stub now compiled, `.exe`-named, primed |
| H4 | F1 spawned-task gate test | Host failure | unchanged, out of scope |
| H5 | F2 MCP DNS-rebinding test | Not triggered this run | unchanged, out of scope |
| H6 | F3 evidence fsync tests | Host failure | Windows `Access is denied`, unchanged, out of scope |

---

## Overall

| Milestone C objective | Status |
| --- | --- |
| Controlled autonomous execution is a single, authorized, auditable pipeline | **PASS** |
| Confirmed defects found in this audit are fixed with regression tests | **PASS** |
| All mandated tests executed and honestly recorded | **PARTIAL** (race and Docker unavailable on host) |
| Production readiness | **Not asserted** by this audit |
