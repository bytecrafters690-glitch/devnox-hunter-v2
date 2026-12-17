-- Additive record of active verification runs (Phase 1). One row per probe the
-- engine sent, linked to the finding it checked. Existing rows are untouched;
-- the table is new and nullable apart from its own required fields.
CREATE TABLE IF NOT EXISTS finding_verifications (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    state       TEXT NOT NULL,
    vuln_class  TEXT NOT NULL DEFAULT '',
    probe       TEXT NOT NULL DEFAULT '',
    poe         INTEGER NOT NULL DEFAULT 0,
    comparison  JSONB NOT NULL DEFAULT '{}',
    reasoning   TEXT NOT NULL DEFAULT '',
    limitations JSONB NOT NULL DEFAULT '[]',
    evidence    JSONB NOT NULL DEFAULT '[]',
    error       TEXT NOT NULL DEFAULT '',
    requests    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_verifications_history ON finding_verifications (finding_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_finding_verifications_state ON finding_verifications (state, created_at DESC);
