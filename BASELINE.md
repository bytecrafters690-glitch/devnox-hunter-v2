# BASELINE — pre-feature-work freeze (PART 5.1)

Captured 2026-12-13 after Steps 0–18 landed and before the PART-5/6
completion pass (flags, benchmark rows, Step-19 acceptance).

## Git baseline

- Tag: `pre-autonomy-baseline` (Step 0) + all Step commits on `main`.
- Working tree: clean at capture time (`git status` empty).
- Latest commit at capture: `149f16d` (Step 18).

## Live-stack baseline (devnox-hunter, API :8797)

DB `artex` on `devnox-hunter-postgres-1`. Row counts at capture
(`testdata/baseline/table_counts.txt`):

| table | rows |
|---|---|
| tasks | 11 (incl. 2 step19 acceptance tasks created during capture) |
| findings | 72 |
| traffic_evidence_snapshots | 190 |
| tool_runs | 84 |
| http_sequences | 0 |
| oob_interactions | 4 |
| diff_runs | 5 |
| payload_library | 15 |
| finding_verifications | 11 |
| browser_sessions | 15 |
| operation_jobs | 12 |
| activity | 129,737 |
| vuln_coverage / eval_runs / postmortem_runs / chains / chain_rules / policies / business_flows / flow_transitions / state_mutations / replay_fixtures | 0 (tables created by migrations 0037–0045 applied 2026-12-13 at hot-swap deploy) |

Note: before the 2026-12-13 redeploy the live DB was at migration 0036 —
migrations 0037–0045 had never been applied to the running stack. The
hot-swapped binary applied them idempotently at boot (verified:
`schema_migrations` max = 45).

## Fixtures (`testdata/baseline/`)

- `routes.txt` — 398 API route registrations grepped from `server/`.
- `tools_registry.txt` — 78 tool rows (`key|system|enabled|deferred`) from the
  live `tools` table.
- `schema.sql` — `pg_dump --schema-only` of DB `artex` (7,926 lines).
- `agent_prompt_hashes.txt` — `agent_id|version|md5(template_text)` (9 rows).
- `table_counts.txt` — counts above.
- `go_test_all.txt` — full `go test ./...` output at capture.

## Live-task comparison set (PART 5.5)

The 7 live tasks referenced by the original audit (ids 19, 42, 44, 47, 49,
52 + earlier) keep their finding/evidence/intent counts in
`testdata/baseline/table_counts.txt` and per-task rows in the DB. Any later
step that changes engine behaviour must diff these counts after a re-run.

## Deploy note

`devnox-hunter:local` image predates Steps 7–18 migrations. The running
container was hot-swapped with a host-built binary (`docker cp` over
`/app/artex` + restart; `restart: unless-stopped` re-execs the replaced
file). A proper image rebuild will bake the same binary + migrations.
