# Surface changelog (Part 5.2)

Additive entries only. Format: date | surface | kind | change | why.

| date | surface | kind | change | why |
|------|---------|------|--------|-----|
| 2026-12-10 | `GET /api/tasks/{id}/oob/interactions` | API route | added (Step 6) | operator view of OOB callbacks |
| 2026-12-10 | `POST /api/tasks/{id}/oob/interactions` | API route | added (Step 6) | dns/smtp listener ingest |
| 2026-12-10 | `/oob/{token}` | public route | added (Step 6) | OOB collection sink (no JWT by design) |
| 2026-12-10 | `oob_interactions` | DB table | added (migration 0031) | OOB callback store |
| 2026-12-10 | `identity_diff` | tool | added to worker+mainagent (Step 7) | differential identity matrix |
| 2026-12-10 | `GET /api/tasks/{id}/diff-runs` | API route | added (Step 7) | list matrix runs |
| 2026-12-10 | `POST /api/tasks/{id}/diff/run` | API route | added (Step 7) | dispatch matrix as operation |
| 2026-12-10 | `operation_jobs.kind` | enum value | `identity_diff` appended (Step 7) | op dispatch kind; additive |
| 2026-12-10 | `diff_runs` | DB table | added (migration 0032) | matrix run audit trail |
| 2026-12-10 | `operation_jobs.kind` CHECK | DB constraint | extended via migration 0033 (drop+re-add, same valid set + `identity_diff`) | new op kind; all prior kinds remain valid |
| 2026-12-10 | `payload_select`, `payload_author`, `payload_outcome`, `exploit_package` | tools | added to worker+mainagent (Step 8) | payload authoring loop; no network targets (noTargetTools) |
| 2026-12-10 | `GET /api/payloads`, `POST /api/payloads/select` | API routes | added (Step 8) | operator library browse + deterministic select |
| 2026-12-10 | `payload_library` | DB table | added (migrations 0034 schema, 0035 seeds) | payload rows with hit/miss promotion |
| 2026-12-10 | `ARTEX_OOB_BASE_URL`, `ARTEX_SCHED_*`, `ARTEX_RECON_*` | config keys | added (Steps 4-6) | feature configuration |
| 2026-12-10 | `POST /api/tasks/{id}/recon/run`, `GET /api/sched/status`, recon "Run recon" button | API/UI | added (Steps 4-5) | deterministic recon + scheduler observability |
|| 2026-12-10 | `vuln_probe` | tool | added to worker+mainagent (Step 9) | missing-class probe primitives; network tool (gate-exempt)
|| 2026-12-10 | `POST /api/tasks/{id}/probe/run` | API route | added (Step 9) | dispatch probe battery as operation
|| 2026-12-10 | `operation_jobs.kind` | enum value | `vuln_probe` appended (Step 9) | op dispatch kind; additive
|| 2026-12-10 | `operation_jobs.kind` CHECK | DB constraint | extended via migration 0036 (drop+re-add, same valid set + `vuln_probe`) | new op kind; all prior kinds remain valid
| 2026-12-13 | `business_logic` | tool | added to worker+mainagent (Step 10) | business-logic state machine; domain tool (noTargetTools) |
| 2026-12-13 | `GET /api/tasks/{id}/business-flows`, `GET /api/tasks/{id}/state-mutations` | API routes | added (Step 10) | flow + mutation inspection |
| 2026-12-13 | `business_flows`, `flow_transitions`, `state_mutations` | DB tables | added (migration 0037) | business-logic state tracking |
| 2026-12-13 | `adversarial_verifier` | tool | added to worker+mainagent (Step 11) | adversarial re-verification; domain tool (noTargetTools) |
| 2026-12-13 | `finding_verifications.spec_json` | DB column | added (migration 0038) | stores verification spec for adversarial replay |
| 2026-12-13 | `chain_engine` | tool | added to worker+mainagent (Step 12) | vuln-class chaining; domain tool (noTargetTools) |
| 2026-12-13 | `chain_rules`, `chains` | DB tables | added (migrations 0039, 0040) | chain rule + completed chain store |
| 2026-12-13 | `policy_ingestion` | tool | added to worker+mainagent (Step 13) | policy text parsing + constraint store; domain tool |
| 2026-12-13 | `policies` | DB table | added (migration 0041) | ingested policy records |
| 2026-12-13 | `coverage_scheduler` | tool | added to worker+mainagent (Step 14) | vuln-class coverage state + priority queue; domain tool |
| 2026-12-13 | `vuln_coverage` | DB table | added (migration 0042) | per-endpoint × vuln-class coverage cells |
| 2026-12-13 | `eval_harness` | tool | added to worker+mainagent (Step 15) | eval corpus replay + fixture store; domain tool (noTargetTools) |
| 2026-12-13 | `replay_fixtures`, `eval_runs` | DB tables | added (migration 0043) | replay fixture + eval run store |
| 2026-12-13 | `finding_verifications.spec_json` | DB column write path | now populated by RecordFindingVerification (Step 11/15) | spec persisted for adversarial replay |
| 2026-12-13 | `postmortem` | tool | added to worker+mainagent (Step 16) | eval-gated learner; domain tool (noTargetTools) |
| 2026-12-13 | `postmortem_runs` | DB table | added (migration 0044) | learner pass audit |
| 2026-12-13 | `rsi_lessons.kind` CHECK | DB constraint | extended via migration 0045 (+ 'check') | postmortem check hints; prior kinds remain valid |
| 2026-12-13 | `ExplorationStore.DB()` | Go API | added (Step 16) | exposes *db.DB for cross-cutting jobs |
| 2026-12-13 | `GET /api/exploration/findings/hardened` | API route | added (Step 17) | schema-gated redacted reports (md/h1/bc templates) |
| 2026-12-13 | `GET /api/tasks/{id}/timeline` | API route | added (Step 18) | unified audit trail (tool runs, findings, sequences, oob, intents, jobs, sessions) |
| 2026-12-13 | `TaskTimeline` | Go API | added (db/observability.go) | UNION ALL merge over 8 task-scoped tables |
| 2026-12-13 | `SweepStuckToolRuns`/`SweepStuckBrowserSessions`/`SweepStuckOperationJobs` | Go API | added (Step 18) | mark expired-running rows failed; engine intent sweep reused |
| 2026-12-13 | `PruneActivity` | Go API | added (Step 18) | retention sweep over tool_runs/sequences/interactions |
| 2026-12-13 | `ARTEX_RETENTION_DAYS` | config key | added (Step 18) | activity retention; unset/0 disables pruning |
| 2026-12-13 | `taskAgents.lastUsed` + idle eviction | Go internals | added (Step 18) | per-task LLM bundle cache evicted after 30m idle |
| 2026-12-13 | `runObsSweep` | background worker | added (Step 18) | hourly stuck-sweep + cache eviction + optional retention |
| 2026-12-13 | worker panic recovery | behavior | changed (Step 18) | panicking intents no longer kill worker goroutine; inflight dec guaranteed |
| 2026-12-13 | `internal/flags` + `ARTEX_FLAGS`, `ARTEX_FLAG_<NAME>` | config keys | added (PART 5.3) | feature-flag mechanism; defaults = current behaviour |
| 2026-12-13 | `postmortem_auto` flag | feature flag | added, default OFF | auto-run postmortem learner on task settle |
| 2026-12-13 | `obs_retention` flag | feature flag | added, default ON | gate for ARTEX_RETENTION_DAYS prune leg |
| 2026-12-13 | `hardened_reports` flag | feature flag | added, default ON | gate for /api/exploration/findings/hardened |
| 2026-12-13 | `POST /api/tasks` auto-launch | behavior | verified (Step 19) | createTask → goal decomposition → engine.Run; zero-input path |
| 2026-12-13 | `scripts/acceptance/run.py`, `testdata/fixtures/vulnapp.py` | tooling | added (Step 19) | zero-input acceptance runner + vuln fixture |
| 2026-12-13 | `BASELINE.md`, `testdata/baseline/`, `ROLLBACK.md` | docs/fixtures | added (PART 5) | baseline freeze + revert index |
| 2026-12-13 | `verify_finding` (API + tool) | tool behavior | changed (auto-derive) | baseline-only calls now derive query param + bounded payload via verification.DeriveInjectionPoint; explicit params still win; underivable cases keep prior refusal |
| 2026-12-13 | `verification.DeriveInjectionPoint` | Go API | added | query-param injection-point derivation for verify specs |
| 2026-12-13 | `Dockerfile.hot` | build | added | hot-bake current binary onto devnox-hunter:local image |
| 2026-12-15 | `vuln_probe` operation | behavior | changed (auto-record) | probe completions now upsert vuln_coverage cells automatically |
| 2026-12-15 | `agent.CapabilityContracts` | Go API | added (PART 2) | contract registry for roadmap capabilities |
| 2026-12-15 | `chain_rules` seed rows | data | added (migration 0046) | 19 built-in chain rules |
