-- Saved stateful HTTP sequences (Phase 9): a reusable template the dashboard
-- can execute. The step spec is sealed with the existing at-rest key because
-- headers and bodies may carry credentials; run-time variables are supplied per
-- execution and are never persisted. Additive only.
CREATE TABLE IF NOT EXISTS http_sequences (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    spec        TEXT NOT NULL,
    hosts       JSONB NOT NULL DEFAULT '[]',
    step_count  INTEGER NOT NULL DEFAULT 0,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_http_sequences_task ON http_sequences (task_id, id DESC);
