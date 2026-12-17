-- Milestone D: append-only remediation lifecycle history.
-- Additive table only. Each operator action (and each recorded comparison) is
-- written here so the lifecycle is auditable without rewriting prior rows.

CREATE TABLE IF NOT EXISTS remediation_events (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    record_id   BIGINT NOT NULL REFERENCES remediation_records(id) ON DELETE CASCADE,
    finding_id  BIGINT NOT NULL,
    action      TEXT NOT NULL,
    from_state  TEXT NOT NULL DEFAULT '',
    to_state    TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    detail      JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_remediation_events_record ON remediation_events (record_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_remediation_events_task ON remediation_events (task_id, id DESC);
