# Milestone D.1 — Database Changes

All D.1 schema work is additive and backward compatible. No existing table,
column, row, constraint or migration checksum was modified; nothing was
dropped, truncated or recreated. Migrations run in order and are idempotent
(`IF NOT EXISTS`; constraint swaps are guarded). Milestone D migrations
0016–0020 are unchanged.

Verified on PostgreSQL 16: `go test ./db/ -run
'TestMigrations|TestOpenMigratesFreshDatabase' -count=1` (see the test report) —
the migration suite re-runs against a real database.

---

## Migration `0021_typed_attack_graph.sql`

New tables (all `task_id → tasks(id) ON DELETE CASCADE`, so deleting a task
does not leave orphans; this existing behaviour is unchanged).

### `graph_entities`
| Column | Type | Notes |
| --- | --- | --- |
| `id` | BIGSERIAL PK | |
| `task_id` | BIGINT NOT NULL | FK tasks |
| `stable_id` | TEXT NOT NULL | unique per task |
| `kind` | TEXT NOT NULL | CHECK in (`root_domain`,`subdomain`,`ip`,`host`,`service`,`endpoint`,`app`,`credential`,`finding`,`identity`,`iam_role`,`permission`,`group`,`trust`,`control`,`boundary`,`cloud_resource`) |
| `label` | TEXT | |
| `asset_id` | BIGINT | FK assets `ON DELETE SET NULL` |
| `finding_id` | BIGINT | FK findings `ON DELETE SET NULL` |
| `attributes` | JSONB `'{}'` | non-secret metadata |
| `source` | TEXT | provenance (`assets`, `findings`, `task_credentials`, `derivation`, `operator:ingest`) |
| `confidence` | DOUBLE PRECISION | CHECK 0..1 |
| `state` | TEXT | CHECK in (`hypothesized`,`inferred`,`partially_validated`,`validated`,`rejected`,`blocked`,`unknown`) |
| `evidence` | JSONB `'[]'` | refs, never raw secrets |
| `explanation` | TEXT | human-readable why |
| `ingested` | BOOLEAN `false` | derived vs explicit row |
| `first_seen`, `last_seen`, `updated_at` | TIMESTAMPTZ | |
| | | `UNIQUE (task_id, stable_id)` |

Indexes: `(task_id, kind)`, `(task_id, state)`, `(task_id, last_seen DESC)`.

### `graph_relationships`
`src_entity_id` / `dst_entity_id` FK `graph_entities ON DELETE CASCADE`;
`rel_type` CHECK in the 17 relationship types (`contains`, `resolves_to`,
`exposes`, `hosts`, `has_finding`, `stores_credential`, `has_credential`,
`authenticates_to`, `member_of`, `grants`, `can_assume`, `trusts`, `protects`,
`within_boundary`, `reachable_via`, `covers`, `associated_with`); `source`,
`confidence` (0..1), `state`, `evidence`, `explanation`, `ingested`,
timestamps. Unique `(task_id, src_entity_id, rel_type, dst_entity_id)` and
`(task_id, stable_id)`. Indexes on `(task_id, rel_type)`, `(task_id, state)`,
`(task_id, src_entity_id)`, `(task_id, dst_entity_id)`.

### `graph_events`
Append-only history: `entity_id`/`relationship_id` (`ON DELETE SET NULL`),
`stable_id`, `kind`, `previous_state`, `state`, `reason`, `detail` JSONB,
`created_by`, `created_at`. Indexes `(task_id, id DESC)` and
`(task_id, stable_id, id DESC)`.

## Migration `0022_remediation_retests.sql`

New table `remediation_retests`:
`task_id` → tasks, `finding_id` → findings (`ON DELETE CASCADE`),
`record_id` → `remediation_records` (`ON DELETE SET NULL`), `dedupe_key`,
`schedule_kind` CHECK (`immediate`,`delayed`,`scheduled`,`recurring`,`manual`),
`state` CHECK (`scheduled`,`ready`,`running`,`awaiting_approval`,`completed`,
`cancelled`,`expired`,`failed`,`blocked`), `plan` JSONB, `attempt`,
`max_attempts`, `interval_seconds`, `next_run_at`, `last_attempt_at`,
`expires_at`, `lease_until`, `lease_owner`, `last_outcome`, `last_reason`,
`last_verification_id` → `finding_verifications` (`ON DELETE SET NULL`),
`last_error`, `created_by`, timestamps.

Indexes:
* `idx_remediation_retests_due (next_run_at) WHERE state IN ('scheduled','ready')` — the worker's hot scan.
* `idx_remediation_retests_task (task_id, created_at DESC)`.
* `idx_remediation_retests_finding (finding_id, created_at DESC)`.
* `uq_remediation_retests_active (finding_id, dedupe_key) WHERE state IN ('scheduled','ready','running','awaiting_approval')` — duplicate-job protection that still lets history reuse a key.

## Migration `0023_detection_connectors_live.sql`

Additive `ALTER TABLE` and one new table:

* `detection_connectors`: `credentials JSONB '{}'` (sealed AES-256-GCM
  envelope under AAD `detection_connectors.credentials`; never selected by
  list/get), `last_health_at TIMESTAMPTZ`, `last_health_ok BOOLEAN`,
  `last_health_error TEXT ''`. A null health timestamp means "never probed",
  not "healthy".
* `detection_runs`: `scenario_version TEXT ''`, `indicator_hits JSONB '[]'`,
  `query_pages INTEGER 0`, `query_requests INTEGER 0`, `truncated BOOLEAN false`.
* `detection_runs` status CHECK replaced (guarded drop/add) to add `blocked`
  and `failed` to the existing vocabulary. Existing rows are all in the old
  subset, so the new constraint validates.
* New table `detection_queries` (one row per read-only query, kept for blocked
  and failed attempts): `task_id` → tasks, `connector_id` →
  `detection_connectors` `ON DELETE SET NULL`, `connector_name`,
  `scenario_id`, `scenario_version`, `window_start/end`, `state` CHECK
  (`completed`,`blocked`,`failed`), `pages`, `requests`, `events`,
  `truncated`, `duration_ms`, `error`, `created_by`, `created_at`.
  Indexes `(task_id, id DESC)`, `(connector_name, id DESC)`.

---

## Preservation notes

* No D.1 migration deletes or rewrites a pre-existing row. `0021` and `0022`
  only add tables; `0023` only adds columns, one table, and widens a CHECK.
* Sealed credentials live in the existing secret-store scheme; the AES key and
  all pre-existing sealed values are untouched.
* Foreign keys use `ON DELETE CASCADE` only for task-owned children (matching
  existing ARTEX behaviour) and `SET NULL` for cross-references, so evidence
  and audit rows are not silently cascaded away when a referenced optional row
  is removed.
* Stored-path reconciliation never deletes `attack_paths` rows; it updates
  `state`/`updated_at` only (see `db/attack_paths.go`), so `first_seen`,
  `last_seen`, risk history and all evidence remain.
