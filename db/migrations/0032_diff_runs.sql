-- Differential identity-matrix runs (Step 7). One row per identity_diff
-- invocation: the request template, the identities replayed, and the scored
-- pairwise result. Feeds IDOR/BOLA/mass-assignment/forced-browsing triage.

CREATE TABLE IF NOT EXISTS diff_runs (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    task_id        BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    label          TEXT NOT NULL DEFAULT '',
    request        JSONB NOT NULL,
    identities     JSONB NOT NULL,
    result         JSONB NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0,
    verdict        TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_diff_runs_exp ON diff_runs (exploration_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_diff_runs_task ON diff_runs (task_id, id DESC);
