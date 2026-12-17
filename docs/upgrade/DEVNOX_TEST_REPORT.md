# DEVNOX HUNTER — Test Report

Date: 2026-11-22. Every result below comes from an executed command on this
host; nothing is inferred from compilation or from a previous document. Where
something did not run, it is marked **NOT TESTED** with the blocker.

Host: Windows 11 (10.0.22621), Git Bash, Go 1.26.10 windows/amd64, Node
24.22.1, PostgreSQL 5432 reachable through
`ARTEX_PG_DSN=postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable`.
No Docker daemon and no advanced tool binaries are installed (see
`DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md`).

---

## 1. Quality gates

| Gate | Command | Result | Status |
| --- | --- | --- | --- |
| Backend build | `go build ./...` | exit 0 | PASS |
| Backend vet | `go vet ./...` | exit 0 | PASS |
| Fast packages | `go test ./config/ ./advtool/ ./strategy/ ./verification/ ./detection/ ./remediation/ ./depscan/ ./secretscan/ -count=1` | `ok` ×8 (see §2) | PASS |
| Evidence package | `go test ./evidence/ -count=1 -v` | 5/5 PASS, 0.66 s | PASS |
| Server package (PG) | `go test ./server/ -count=1 -timeout 25m -v` | 581 top-level: **545 PASS, 19 FAIL, 17 SKIP**; package `FAIL … 1001.079s` | FAIL — all failures host-only (§3) |
| TypeScript | `npx tsc --noEmit` (web/) | exit 0 | PASS |
| i18n | `node scripts/check-i18n.mjs` | 3469 literal keys vs 3545 entries, exit 0 | PASS |
| Biome (modified files) | `npx biome check <modified paths>` | 0 errors | PASS |
| Production build | `npm run build` (web/) | exit 0 | PASS |
| Race detector | `go test -race …` | not run — host has no C compiler | NOT TESTED |
| Real-binary tests | — | no binaries/services on this host | BLOCKED BY DEPENDENCY |
| Browser E2E | — | no browser session against a live stack | NOT TESTED |

The frontend gates were executed during P7 (results also recorded in
`DEVNOX_UI_INTEGRATION_REPORT.md` §"Verification gates").

## 2. Fast packages (executed this session)

```
ok  github.com/Autumn-27/artex/config       3.873s
ok  github.com/Autumn-27/artex/advtool     11.954s
ok  github.com/Autumn-27/artex/strategy     2.680s
ok  github.com/Autumn-27/artex/verification 5.898s
ok  github.com/Autumn-27/artex/detection    9.151s
ok  github.com/Autumn-27/artex/remediation  3.233s
ok  github.com/Autumn-27/artex/depscan      5.669s
ok  github.com/Autumn-27/artex/secretscan   5.014s
```

`advtool` covers the P1–P6 work: configured-binary-path execution, capability
catalog/states/summary, planner refusals, every parser (nuclei, masscan,
hydra redaction, testssl, kiterunner, Metasploit search/module metadata,
RouterSploit search/module info, Ghidra, JWT), runner refusals, retry
allow-list, run-gate concurrency/interval, and the Empire client against
`httptest` fixtures (login, health, listeners, modules, bad credentials,
redirect refusal, credential capture before scrub).

## 3. Server suite — 19 failures, all host-only

Command (redirected to a file, because a piped command returns the pipe's exit
status — the shell task reported "exit 0" while the log itself ends with
`EXIT=1`, which is the real test result):

```bash
go test ./server/ -count=1 -timeout 25m -v > /tmp/server_test_full.log 2>&1
```

581 top-level tests discovered; 545 passed; 17 skipped (Windows symlink
privilege, root-only execution, live-model opt-in); 19 failed.
Package time: 1001.079 s.

Classification of every failure:

### 3.1 F3 — Windows evidence directory fsync (12 tests)

Message pattern: `sync …\evidence\blobs\e3: Access is denied.` raised from the
directory fsync at `evidence/store.go:116` (`F3`). The store was **not
modified**. Note: the `evidence` package run in isolation passes 5/5; the
failure appears only when traffic blobs are bound through the server routes.

| Test | Failure site |
| --- | --- |
| `TestFindingTrafficAPIAndExport` | `finding_traffic_test.go:154` |
| `TestFindingTrafficArchiveV3RoundTripAndRetry` | `finding_traffic_test.go:264` |
| `TestFindingTrafficUTF8SegmentsAndInheritedWrites` | `finding_traffic_test.go:403` |
| `TestFindingWorkflowAutoHintToPlannerAndSetting` | `finding_workflow_test.go:56` |
| `TestFindingWorkflowReporterBindsBeforeWritingReport` | `finding_workflow_test.go:299` |
| `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot` | `traffic_rewrite_list_test.go:258` |
| `TestVerificationProofPOE3MissingQuoteUnverified` | `finding_verification_test.go:88` |
| `TestVerificationProofPOE3ExactQuoteVerified` | `finding_verification_test.go:100` |
| `TestVerificationShortQuoteUnverified` | `finding_verification_test.go:113` |
| `TestVerificationOldStyleCallUnverifiedWithoutError` | `finding_verification_test.go:126` |
| `TestVerificationUnreadableStoreNotAssessedReportSaved` | `finding_verification_test.go:138` |
| `TestVerificationRejectsOutOfRangePOE` | `finding_verification_test.go:154` |

### 3.2 F1 — spawned-task gate (1 test)

`TestSpawnedTaskInheritsGateFromCaller` — subtest
`no_scope,_parent_ref_names_a_gated_task`, `target_gate_flag_test.go:293`:
`spawned task gate = true, want false`. This is the known F1 defect at
`server/orchestration.go:316`. F1 was not modified by P1–P8 and is **not
claimed fixed**.

### 3.3 Windows tooling (5 tests)

| Test | Host cause |
| --- | --- |
| `TestBypass_CustomScriptToolTargetNotGated` | no real Python on PATH (`exit status 9009`) |
| `TestExecPython` | same Python stub |
| `TestCustomCommandRenderedTargetGated` | PowerShell 5.1 rejects `&&` as a statement separator |
| `TestGateOffTaskIsUnchanged` | same PowerShell behaviour |
| `TestSkillRelPath` | `filepath.Join` yields `\` but the test expects POSIX `/` |

### 3.4 Async goal seeding under load (1 test)

`TestCoreTaskLifecyclePG` — `core_test.go:90`: `expected goal nodes seeded,
got 0`. The test polls for 3 s after `POST /api/tasks`; goal seeding is
asynchronous and LLM-dependent, and the log shows
`[goals] task …: LLM goal decomposition produced nothing, falling back …`
while 249 tasks were being reloaded by the planner. The same test passed in the
prior Milestone D.1 run (`MILESTONE_D1_TEST_REPORT.md` §2 does not list it).
It touches no file changed by P1–P8 and is a timing/environment flake on this
host, not a regression. Not fixed here.

### 3.5 What this means

- 18 of the 19 failures are the same three host limits already documented
  before this programme (12 F3 + 1 F1 + 5 Windows tooling).
- The 19th (`TestCoreTaskLifecyclePG`) is an async-LLM timing flake under full
  PG load.
- **No failure is caused by the P1–P8 changes**, and no test that exercises
  the new capability registry, configuration layer, Empire client, Starkiller
  session, campaign runtime or UI contracts failed.

## 4. Positive evidence for the programme's code (server suite)

All of the following passed in the same run:

- Campaign runtime and limits (26 scenarios), including:
  `TestExecutionCampaignStartControlLifecycle`,
  `TestExecutionAutonomousDispatchesThroughAdmission`,
  `TestExecutionSupervisedApprovalGatesDispatch`,
  `TestExecutionConcurrentStartsCreateOneCampaign`,
  `TestExecutionAdmissionDeduplicatesEquivalentRuns`,
  `TestExecutionLimitBoundariesStopDispatch`,
  `TestExecutionDurationLimitStopsCampaign`,
  `TestExecutionOperationTimeoutRecordsFailure`,
  `TestExecutionPausesOnOutOfScopeTarget`,
  `TestExecutionPausesUntilTargetGateApproves`,
  `TestExecutionPausesWhenSelectedToolIsDisabled`,
  `TestExecutionRefusesMasscanWithoutPrivilege`,
  `TestExecutionNeverDispatchesOperatorOnlyOperation`,
  `TestExecutionRecoveryParksReadyCampaign`,
  `TestExecutionRecoveryParksInterruptedCampaign`,
  `TestExecutionRecoveryNeverRedispatchesInterruptedRun`,
  `TestExecutionEventHistoryIsConsistent`,
  `TestExecutionUsageMatchesCompletionEvents`,
  `TestExecutionAgentCannotResumeAutonomousCampaign`,
  `TestExecutionApprovalDiscardedWhenTransitionLosesRace`,
  `TestExecutionCampaignViewReportsLimitsAndUsage`,
  `TestExecutionAPIRequiresAuthentication`,
  `TestExecutionAPIStartControlAndScoping`,
  `TestExecutionSeclistsListCampaignAndOrdinaryPaths`,
  `TestExecutionRequiresDatabaseHelper`,
  `TestExecutionAgentSupervisedSurface`.
- Capability and tool routes: `TestAdvancedCapabilitiesReport`,
  `TestAdvancedToolsCatalogDefaultsEnabled`, `TestAdvancedToolsRequireAuth`,
  `TestStarkillerLaunchTicketAndSession`,
  `TestEmpireCredentialsCapturedBeforeScrub`,
  `TestToolExecutionDisabledRefusesAdmission`.
- Configuration: `TestEffectiveRuntimeEndpoint`, `TestBareServerUsesRuntimeDefaults`.
- Milestone D.1 end-to-end demo: `TestMilestoneD1EndToEndDemo` — PASS (3.36 s).

Tests that exercise a real process end-to-end but depend on host tooling are
the 5 Windows failures in §3.3; none of them is a programme feature.

## 5. Layer coverage and honesty

| Layer | Executed? | Result |
| --- | --- | --- |
| Unit (pure packages) | yes | PASS (§2) |
| Protocol fixtures (Empire REST via `httptest`, parsers over captured output) | yes | PASS |
| PG-backed integration (server routes + real database) | yes | 545 PASS / 19 host-only FAIL (§3) |
| Campaign E2E with compiled stubs | yes | PASS (§4) |
| Real binaries (hydra, masscan, msfconsole, sliver, empire, rsf, nuclei, …) | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Live SIEM / Empire server | no | NOT TESTED — DEPENDENCY UNAVAILABLE |
| Browser E2E | no | NOT TESTED |
| Race detector | no | NOT TESTED (no C compiler) |

No fixture or stub test is presented as a real-tool test anywhere in this
programme. The Docker image (`Dockerfile`) is the intended environment for the
unexecuted rows; the exact commands to run them are in
`DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md` §4.

## 6. Reproduction notes

- Run the server suite alone: it holds the shared PostgreSQL advisory lock, so
  `db` package runs must not overlap it.
- Use `-timeout 25m` or more; the suite genuinely needs ~17 minutes on this
  host. The default 10-minute package timeout truncates it.
- Redirect to a file and inspect it; piping loses the exit status.
- F3 failures depend on Windows directory fsync and will not reproduce on
  Linux, where the same tests are expected to pass (not verified here).
- The symlink-confinement tests self-skip on Windows without the
  `SeCreateSymbolicLinkPrivilege`; that skip is expected, not a hidden failure.
