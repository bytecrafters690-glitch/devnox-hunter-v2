-- Autonomous Security Reasoning & Strategy Engine. Two additive tables:
--   strategy_versions: append-only, versioned strategies per task. The full
--                      strategy (intelligence digest, objectives, plan, reasoning)
--                      is kept as JSONB so a decision can be audited later.
--   strategy_decisions: the decision log (generated, reassessed, paused, resumed,
--                      cancelled, completed, approved, rejected, refused, ...).
-- Nothing existing is altered, no row is deleted and no checksum changes.

CREATE TABLE IF NOT EXISTS strategy_versions (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    version      INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active'
                 CHECK (status IN ('active','paused','cancelled','completed')),
    strategy     JSONB NOT NULL,
    intel_digest TEXT NOT NULL DEFAULT '',
    summary      TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    created_by   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, version)
);

CREATE INDEX IF NOT EXISTS idx_strategy_versions_task ON strategy_versions (task_id, version DESC);

CREATE TABLE IF NOT EXISTS strategy_decisions (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    version    INTEGER NOT NULL DEFAULT 0,
    kind       TEXT NOT NULL,
    detail     JSONB,
    reason     TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_strategy_decisions_task ON strategy_decisions (task_id, id DESC);
