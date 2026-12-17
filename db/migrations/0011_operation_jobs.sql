-- Dashboard-triggered operations (Phase 9). One row per dispatched job; the
-- row is the durable lifecycle and audit trail (who asked, when it started and
-- ended, the safe result summary). No request/response bodies or credentials
-- are ever stored here. Additive only: existing rows are untouched.
CREATE TABLE IF NOT EXISTS operation_jobs (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL
                 CHECK (kind IN ('verify_finding','secret_scan','dependency_scan','http_sequence')),
    target       TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued','running','completed','failed','cancelled','rejected')),
    dedup_key    TEXT NOT NULL DEFAULT '',
    progress     TEXT NOT NULL DEFAULT '',
    result_ref   TEXT NOT NULL DEFAULT '',
    result       JSONB,
    error        TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

-- One active job per (task, kind, dedup key): a second click while the first
-- dispatch is queued/running returns the existing row instead of repeating the
-- operation. Completed jobs drop out of the index, so an explicit retry works.
CREATE UNIQUE INDEX IF NOT EXISTS uq_operation_jobs_active
    ON operation_jobs (task_id, kind, dedup_key)
    WHERE status IN ('queued','running') AND dedup_key <> '';

CREATE INDEX IF NOT EXISTS idx_operation_jobs_task ON operation_jobs (task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_operation_jobs_status ON operation_jobs (status, created_at DESC);
