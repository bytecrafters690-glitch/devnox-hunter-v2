# Milestone D — Database Migration Report

Date: 2026-11-22
Database: PostgreSQL 16 (development validation ran against
`postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable`).

## 1. Migration model

The project embeds `db/migrations/*.sql` (`//go:embed`) and applies them at
startup through `applyMigrations` (`db/migrate.go`). Each migration runs in its
own transaction with its `schema_migrations` row; the row stores a SHA-256
checksum of the file. A previously applied migration whose name or checksum
differs from the shipped file is rejected — published migrations are immutable.

Milestone D therefore adds **new** files only (0016–0020). Existing migrations
0001–0015 were not edited, renamed or reordered. `db/schema.sql` was updated as
the reference snapshot, not as an applied migration.

## 2. New migrations

### 0016_attack_path_intelligence.sql

Creates:

| Table | Purpose | Key constraints |
| --- | --- | --- |
| `intel_snapshots` | Append-only understanding snapshots | `UNIQUE (task_id, digest)`; FK `task_id → tasks(id) ON DELETE CASCADE`; index `(task_id, id DESC)` |
| `attack_paths` | Current state per route signature | `UNIQUE (task_id, signature)`; state CHECK over the six path states; `confidence` CHECK `0..1`; FK `task_id → tasks(id) ON DELETE CASCADE`; indexes `(task_id, risk DESC)`, `(task_id, state)` |
| `attack_path_events` | Append-only state history | FK `task_id`, optional `path_id → attack_paths(id) ON DELETE CASCADE`; index `(task_id, id DESC)` |

Columns of `attack_paths`: `signature, state, confidence, risk, score_breakdown
JSONB, entry, target, hops, findings BIGINT[], steps/evidence/prerequisites/
missing_evidence JSONB, first_seen, last_seen, updated_at`.

Why the digest uniqueness matters: a re-observation that produces the same
digest cannot insert a second snapshot, so repeated polling cannot churn the
history or create strategy versions.

### 0017_exploit_verification.sql

Additive columns on the existing `finding_verifications` table:

```sql
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS adapter    TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS method     TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS outcome    TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS risk       TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS confidence DOUBLE PRECISION NOT NULL DEFAULT 0;
```

Plus index `idx_finding_verifications_outcome (outcome, created_at DESC)`.

No row is rewritten. Pre-D rows read back with empty metadata; the read path
maps the legacy engine state to the outcome vocabulary (`outcomeFromState`).

### 0018_remediation_lifecycle.sql

| Table | Purpose | Key constraints |
| --- | --- | --- |
| `remediation_records` | One current lifecycle row per finding | `UNIQUE (finding_id)`; state CHECK over all 11 states; FK `task_id → tasks(id) ON DELETE CASCADE`; FK `finding_id → findings(id) ON DELETE CASCADE`; indexes `(task_id, updated_at DESC)`, `(task_id, state)` |
| `remediation_verifications` | Append-only before/after comparisons | outcome CHECK over the five comparison outcomes; optional FKs to `finding_verifications(id) ON DELETE SET NULL`; index `(record_id, id DESC)` |

### 0019_detection_validation.sql

| Table | Purpose | Key constraints |
| --- | --- | --- |
| `detection_connectors` | Configured integrations | `UNIQUE (name)`; kind CHECK over the ten connector kinds; `enabled` default false |
| `detection_runs` | Stored evaluations | status CHECK over the six statuses; optional FK `connector_id → detection_connectors(id) ON DELETE SET NULL`; optional FK `activity_run_id → tool_runs(id) ON DELETE SET NULL`; indexes `(task_id, id DESC)`, `(task_id, status)`, `(task_id, scenario_id, id DESC)` |

Deleting a connector keeps its historical runs (connector name is copied into
the run). Deleting a task or tool run never cascades into a connector.

### 0020_remediation_events.sql

Creates `remediation_events`: append-only lifecycle log with `action`,
`from_state`, `to_state`, `reason`, `created_by`, `detail JSONB`; FKs
`task_id → tasks(id) ON DELETE CASCADE` and
`record_id → remediation_records(id) ON DELETE CASCADE`; indexes on
`(record_id, id DESC)` and `(task_id, id DESC)`.

## 3. Preservation analysis

| Risk | Assessment |
| --- | --- |
| Existing tables altered destructively | None. 0017 only adds columns with defaults. |
| Data loss | None. No `DROP`, `TRUNCATE`, `DELETE` or type change in 0016–0020. |
| Orphaned history | Connector/verification references use `SET NULL`; task/finding/record references cascade only when the owning row is deleted by the existing application flow. |
| Migration checksum drift | 0001–0015 untouched; new files appended with higher versions. |
| Startup failure on old database | `CREATE TABLE IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS` make the upgrade idempotent if a prior attempt was partially applied and rolled back. |
| Rollback | No down-migrations exist in this project. Rollback = restore the pre-upgrade backup; dropping the new tables would also be safe for the old binary because nothing old references them, but a restore is the supported path. |

## 4. Verified behaviour

* `db` package tests (which include migration and schema checks) pass against a
  live PostgreSQL instance (`ok github.com/Autumn-27/artex/db 228.221s`).
* `server` Milestone D tests create real tasks, snapshots, paths, remediation
  records, connectors and detection runs, then delete the tasks; the cascades
  remove the child rows without errors.
* `UNIQUE (task_id, digest)` was exercised by the intelligence API test: the
  second refresh returns `created=false` with the same digest.
* Conditional remediation updates return a concurrent-change error instead of
  double-advancing a record (`TransitionRemediation` compares the expected
  state).

## 5. Upgrade checklist

1. Take a verified backup (`pg_dump`) before upgrading.
2. Deploy the new binary; migrations run automatically at startup.
3. Confirm `SELECT version, name, checksum FROM schema_migrations WHERE version >= 16;`
   lists 0016–0020 and nothing earlier changed.
4. Confirm the new tables exist:
   `\dt intel_snapshots attack_paths attack_path_events remediation_records remediation_verifications remediation_events detection_connectors detection_runs`.
5. Smoke-test the read endpoints (they only read):
   `GET /api/tasks/{id}/intelligence`, `/attack-paths`, `/remediation`,
   `/detections`.
6. Only then use the explicit refresh/evaluate endpoints.
