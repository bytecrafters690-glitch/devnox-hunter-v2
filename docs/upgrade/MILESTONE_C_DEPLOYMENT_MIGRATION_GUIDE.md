# DEVNOX HUNTER — Controlled Autonomous Execution Engine

## Deployment and Migration Guide (Milestone C)

Date: 2026-11-22
Baseline commit: `e01c41e`
Prerequisite: Milestone B strategy engine deployed (migration `0014_strategy_engine.sql`)
Migration: `db/migrations/0015_autonomous_execution.sql` (additive)
Audit: `MILESTONE_C_PRE_IMPLEMENTATION_AUDIT.md`

---

## 1. What this upgrade adds

| Item | Change | Operator action |
| --- | --- | --- |
| New migration `0015_autonomous_execution.sql` | Three additive tables, one partial unique index, widened `tool_runs.source` check | none — applied automatically on startup |
| Migrations 0001–0014 | **Unchanged**, checksums preserved | none |
| Existing tables (`tasks`, `strategy_versions`, `strategy_decisions`, `tool_runs`, findings, evidence, assets) | Not altered except the widened source check on `tool_runs` | none |
| New routes | Ten task-scoped `/api/tasks/{id}/execution…` routes | none |
| New agent actions | `execution_status`, `execution_start`, `execution_control` on `advanced_tool` | none — available to task-bound agents |
| Dashboard | "Autonomous execution", "Execution timeline", "Controls", "Transparency" cards on `/function/strategy` | none |
| Tool policies | **No change.** Hydra stays operator-only; Sliver/Empire/Metasploit/RouterSploit/Starkiller stay status-only; masscan still requires `CAP_NET_RAW` and is refused without it | none |
| Container capabilities | **No change.** No new capability, no privileged mode | none |
| Configuration | No new required setting | none |

Nothing starts automatically. After the upgrade every existing task has **zero campaigns**; a campaign exists only after an operator (or a task-bound agent, in supervised mode only) performs an explicit start.

---

## 2. Requirements

- PostgreSQL 12+ with the same `ARTEX_PG_DSN` (environment) or `config.json` database settings as before. The execution API answers `503` when PostgreSQL is not configured; the rest of the product behaves exactly as before.
- An **active strategy** for a task before a campaign can start (Milestone B). Without a strategy, start is refused with a clear error.
- The operating system privileges the tools already require. The engine does **not** grant `CAP_NET_RAW`; if the host lacks it, masscan candidates are rejected with `privilege_unavailable` and the audit records why.

---

## 3. Pre-upgrade backup

Take a database backup even though the migration is additive:

```bash
pg_dump --format=custom --file=devnox-pre-milestone-c.dump "$ARTEX_PG_DSN"
```

Docker deployments can use the existing backup helper (`./backup.sh` / the documented `pg_dump` volume procedure). Do not use `docker compose down -v`.

---

## 4. Upgrade — Docker Compose

```bash
# 1. Stop the app without removing volumes
docker compose stop artex

# 2. Update the checkout / image
git pull   # or copy the new tree

# 3. Rebuild and start; migrations run on startup
docker compose build artex
docker compose up -d artex
docker compose logs -f artex     # expect: migrations 0001..0015 applied/verified, recovery messages
```

Startup order inside the server (`server/server.go`), under the schema advisory lock (key `7337741001`):

1. Embedded migrations are applied/verified. A checksum mismatch on any existing migration aborts startup — this is the intentional guard that migrations 0001–0014 are unchanged.
2. `FailInterruptedToolRuns` marks any queued/running tool run left by the previous process as failed (pre-existing rule).
3. `RecoverExecutionCampaigns` parks interrupted campaigns (`running`/`stopping`/`ready` → `paused`; a never-started `created` → `failed`) and appends `campaign_recovered`. **No campaign is launched.**
4. The server begins serving; no execution loop starts until an operator starts a campaign.

---

## 5. Upgrade — binary / systemd

```bash
# 1. Stop the service
sudo systemctl stop artex

# 2. Back up the database (section 3)

# 3. Deploy the new binary and the rebuilt frontend assets
sudo install -m 0755 artex /opt/artex/artex
# static assets: web/build or the documented web root

# 4. Start
sudo systemctl start artex
journalctl -u artex -n 100       # migrations + recovery lines
```

`ARTEX_*` environment variables, the `artex` unit name, the data directory, keys and cookies are unchanged.

---

## 6. Post-upgrade verification

### 6.1 Schema

```sql
-- Migration 15 recorded; earlier versions untouched
SELECT version, name FROM schema_migrations ORDER BY version;

-- Three new tables exist and are empty on a fresh upgrade
SELECT count(*) FROM execution_campaigns;
SELECT count(*) FROM execution_events;
SELECT count(*) FROM execution_checkpoints;

-- The widened provenance check
SELECT conname, pg_get_constraintdef(oid)
FROM pg_constraint WHERE conname = 'tool_runs_source_check';
-- expect: CHECK (source IN ('dashboard','agent','system','campaign'))

-- At most one live campaign per task
SELECT indexname FROM pg_indexes WHERE indexname = 'uq_execution_campaign_active';
```

### 6.2 Behaviour

1. Log in to the dashboard and open **Strategy Engine** (`/function/strategy`). The "Autonomous execution" card shows no campaign and the defaults (`max_operations` 10, per-version 5, depth 8, duration 60 min, retries 1, consecutive failures 2, repeats 0, budget 10).
2. `GET /api/tasks/{id}/execution` returns `campaign: null`, `active: false`.
3. Start a **supervised** campaign on a test task with a benign tool and a scope-approved target. The timeline should show `campaign_started`, `mode_selected`, `decision_generated`, then either `approval_requested` or `admission_rejected` with a reason.
4. Approve or reject from the Controls card and confirm the timeline and usage update.
5. Pause; confirm `campaign_paused` and that no new operation is selected. Cancel; confirm `campaign_cancelled` and that a cancelled campaign cannot be resumed.
6. Restart the server during a running campaign: on startup the campaign must be `paused` (or `failed` for a never-started campaign), the interrupted run must be `failed`, and **nothing may be redispatched** until you resume.

Do not perform step 3 against a production target without authorization; a scope-approved staging target is sufficient.

---

## 7. Rollback

The schema change is additive, but the migration runner is strict: **a binary refuses to start if the database has a migration it does not ship** (`applyMigrations`, `db/migrate.go`). Therefore:

- **Rolling forward** (deploy a newer binary that still contains 0015): always safe; nothing to do.
- **Rolling back the code to a binary that predates 0015** requires restoring the database to the pre-upgrade backup from section 3, because the old binary would reject the recorded migration 15. The restore removes the three execution tables and all campaign history, which is why it is a last resort.
- If you must roll the code back but keep campaign history, deploy a rebuild of the previous code that still embeds `0015_autonomous_execution.sql` (a forward-compatible binary); the old code ignores the new tables and the `'campaign'` provenance value.
- Editing or deleting the `schema_migrations` row for 0015 while dropping the three tables is technically possible but destroys campaign history and is not recommended.
- **Never** reset the database, never `docker compose down -v`, never drop unrelated tables.

---

## 8. Operational runbook

| Situation | What the engine does | What the operator does |
| --- | --- | --- |
| Campaign paused with `out_of_scope` / `gate_required` | Parks; no dispatch | Fix scope or approve the target in the target gate, then Resume |
| Campaign paused with `tool_disabled` / `tool_unavailable` | Parks | Enable the tool or install it, then Resume |
| Operator-only operation selected | `approval_requested` (`operator_only`) then `completed` | Run the operation manually if desired; the engine will not |
| Masscan without `CAP_NET_RAW` | `<tool>` candidate rejected with `privilege_unavailable`; campaign continues or stops at a limit | Grant the capability deliberately (outside this product) or accept the refusal |
| Repeated failures | Campaign `failed` at `max_consecutive_failures` | Inspect events and the failed runs; start a new campaign after fixing the cause |
| Budget exhausted | `budget_exhausted` with `stop_limit` naming the limit | Start a new campaign with new limits; the old one is immutable |
| Server crash | Campaigns parked `paused`; runs failed | Review `campaign_recovered` events, then Resume |
| Reasoning/strategy read failure | Campaign `paused`, last strategy preserved | Restore the reasoning service, then Resume |

Limits can be tightened or raised mid-campaign (`PUT .../execution/limits`); they apply from the next cycle. Terminal campaigns reject limit changes.

---

## 9. Data preservation statement

- Migrations 0001–0014 and their recorded checksums are unchanged; the migration runner aborts on a mismatch.
- No existing row is deleted, rewritten or backfilled. Existing campaigns, tasks, users, assets, findings, evidence and tool-run history are untouched.
- `tool_runs.source` gains one allowed value; every existing row already satisfies the new check.
- No route is removed. No tool capability is granted. No mock data is introduced.
- Deferred audit issues **F1, F2 and F3 remain untouched**.
