# Milestone D — Deployment Guide

Date: 2026-11-22
Audience: operators upgrading an existing DEVNOX HUNTER / ARTEX deployment.

This guide covers the Milestone D upgrade only. It assumes the Milestone A/B/C
stack is already deployed and that the Target Gate and authorization model are
configured.

## 1. Prerequisites

* PostgreSQL 16 reachable from the backend (`ARTEX_PG_DSN`).
* An existing database with migrations up to 0015 applied.
* The same encryption keys and secret store as the current deployment — do not
  rotate or replace them during this upgrade.
* The frontend built from `web/` (Node 20+, npm).
* A verified `pg_dump` backup taken immediately before the upgrade.

## 2. What the upgrade changes

* Backend: new packages (`attackgraph`, `detection`, `remediation`,
  `verification/adapters.go`) and new server adapters; existing behavior is
  unchanged except that `verify_finding` now records adapter/outcome metadata.
* Database: five new migrations (0016–0020), additive only. 0017 adds five
  columns with defaults to `finding_verifications`.
* Frontend: new `/function/validation` page, navigation entry, strategy page
  explanation card, types and API client.
* No environment variable is required by Milestone D. No new secret is needed.
  Detection connector configuration stores non-secret metadata only.

## 3. Upgrade procedure

### 3.1 Backup

```bash
pg_dump "$ARTEX_PG_DSN" -Fc -f devnox-pre-milestone-d.dump
```

Store the dump outside the host. Confirm restore works in a scratch database if
the upgrade is business-critical.

### 3.2 Backend

1. Stop the backend service.
2. Deploy the new binary (or rebuild from source: `go build ./...`).
3. Start the backend. Migrations run automatically at startup and each runs in
   its own transaction.
4. Watch the log for migration failures. A checksum/name mismatch on 0001–0015
   means the deployed code does not match the database; stop and investigate
   rather than forcing the migration.

### 3.3 Verify schema

```sql
SELECT version, name FROM schema_migrations WHERE version >= 16 ORDER BY version;
-- expect 0016 … 0020
```

```sql
SELECT column_name FROM information_schema.columns
WHERE table_name = 'finding_verifications'
  AND column_name IN ('adapter','method','outcome','risk','confidence');
-- expect 5 rows
```

### 3.4 Frontend

```bash
cd web
npm ci
npm run test:i18n
npx tsc --noEmit
npx next build
```

Deploy the `web/` build using your usual process. The new page is available at
`/function/validation` for authenticated users.

## 4. Post-upgrade smoke tests

All endpoints require the normal session/JWT used by the dashboard.

```bash
# read-only derivations (no writes, no execution)
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/tasks/$TASK/intelligence"   | head -c 400
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/tasks/$TASK/attack-paths"   | head -c 400
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/tasks/$TASK/remediation"    | head -c 400
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/tasks/$TASK/detections"     | head -c 400
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/verification/adapters"      | head -c 400
```

Expected: 200 with the shapes documented in the API reference. A `503` means
the database is unavailable; a `404` means the task does not exist.

Then, deliberately:

1. **Record snapshot** on the Intelligence tab, or
   `POST /api/tasks/{id}/intelligence/refresh`. A second immediate refresh must
   return `"created": false`.
2. **Recompute and store** attack paths; confirm `summary.total` and that no
   route becomes `validated` without verification evidence.
3. Create a connector (e.g. `lab-siem`, kind `siem`, enabled) and evaluate a
   scenario with a small JSON event array. Confirm the result is one of the six
   statuses and that `integration_unavailable` appears when the connector is
   disabled.
4. On a finding, run the normal verification flow twice, move the remediation
   record to `verification_pending`, then use **Verify** and confirm the state
   is `resolved`, `partially_resolved`, `reopened` or `unable_to_verify` with a
   stored comparison.

Do not skip step 4's prerequisite: the verify endpoint returns `422` until two
verification runs exist, by design.

## 5. Configuration notes

| Setting | Where | Notes |
| --- | --- | --- |
| Connector name/kind/enabled/capabilities | Dashboard → Detection tab or `PUT /api/detection/connectors/{name}` | Capabilities are filtered to what the kind can supply |
| Connector credentials | Existing secret store | Never put credentials in `config` |
| Telemetry | Operator JSON import | Max 8 MiB / 5 000 events |
| Verification proxy/CA | Existing `verify_finding` configuration | Unchanged by this milestone |
| Target gate/authorization | Existing task configuration | Required before any verification or remediation retest |

## 6. Rollback

There are no down-migrations. Two supported paths:

1. **Restore the backup** (`pg_restore`) and redeploy the previous binary. This
   is the clean rollback and also removes the new tables/columns.
2. **Leave the new objects in place** and redeploy the previous binary. The old
   code never reads 0016–0020 tables; the added `finding_verifications` columns
   have defaults, so old inserts still work. This path loses only the Milestone D
   derivations, not pre-existing data.

Do not manually `DROP` tables while the new backend is running.

## 7. Operating notes

* Milestone D runs no background jobs. Intelligence snapshots, path
  recomputation and detection evaluation happen only when an operator invokes
  them.
* Attack paths and remediation records are derivations of stored evidence;
  deleting a task removes its rows through `ON DELETE CASCADE`. Deleting a
  detection connector leaves historical runs intact (`SET NULL` + copied name).
* A failed or unavailable check is stored as such. Do not "fix" a
  `telemetry_missing` or `unable_to_verify` result by editing rows; supply the
  missing telemetry or an independent retest.
* If the verification timing probe fails on a busy host, the engine reports
  `rejected`/`inconclusive`; rerun on a quiet host rather than forcing a verdict.

## 8. Troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| Startup fails on migration checksum | Binary does not match database history (0001–0015 edited) | Restore the expected migration files; do not force |
| `503 database not available` | `ARTEX_PG_DSN` wrong or database down | Fix connectivity; retry |
| Detection always `integration_unavailable` | Connector disabled or absent | Enable/create the connector |
| Detection always `telemetry_missing` | Imported events have the wrong kind/marker or fall outside the activity window | Check `expected_telemetry` and timestamps |
| `422` on verify | Record not `verification_pending` or fewer than two runs | Run the normal verification flow first |
| `409` on transition | Another operator changed the record | Reload the page and retry |
| Strategy page shows no "Why this step" | No current decision exists | Generate/refresh the strategy |
