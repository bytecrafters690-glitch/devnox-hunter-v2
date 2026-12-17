-- Milestone C: controlled autonomous execution. Three additive tables plus a
-- widened provenance check on tool_runs. Nothing is dropped, rebuilt or
-- backfilled; every existing row and the checksums of migrations 0001-0014 are
-- untouched.
--
--   execution_campaigns:   one persistent campaign per task (at most one active).
--   execution_events:      append-only audit log (selection, admission, dispatch,
--                          result, reassessment, pause/resume/cancel, recovery).
--   execution_checkpoints: append-only per-cycle snapshot used for diagnostics
--                          and safe restart recovery.
--
-- campaign_source: the engine dispatches through the existing admission path, so
-- its runs are ordinary tool_runs rows; only the provenance value is new.

CREATE TABLE IF NOT EXISTS execution_campaigns (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    state           TEXT NOT NULL DEFAULT 'created'
                    CHECK (state IN ('created','ready','running','waiting_approval',
                                     'paused','stopping','completed','cancelled',
                                     'failed','budget_exhausted')),
    mode            TEXT NOT NULL CHECK (mode IN ('supervised','autonomous')),
    strategy_version INTEGER NOT NULL DEFAULT 0,
    authorized_by   TEXT NOT NULL DEFAULT '',
    authorized_at   TIMESTAMPTZ,
    limits          JSONB NOT NULL DEFAULT '{}'::jsonb,
    usage           JSONB NOT NULL DEFAULT '{}'::jsonb,
    pending_decision JSONB,
    current_run_id  BIGINT REFERENCES tool_runs(id) ON DELETE SET NULL,
    last_decision   JSONB,
    stop_reason     TEXT NOT NULL DEFAULT '',
    stop_limit      TEXT NOT NULL DEFAULT '',
    last_error      TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at      TIMESTAMPTZ,
    ended_at        TIMESTAMPTZ,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- At most one live campaign per task. The partial index makes a duplicate start
-- request fail atomically instead of racing two loops.
CREATE UNIQUE INDEX IF NOT EXISTS uq_execution_campaign_active
    ON execution_campaigns (task_id)
    WHERE state IN ('created','ready','running','waiting_approval','paused','stopping');

CREATE INDEX IF NOT EXISTS idx_execution_campaigns_task
    ON execution_campaigns (task_id, id DESC);

CREATE TABLE IF NOT EXISTS execution_events (
    id               BIGSERIAL PRIMARY KEY,
    campaign_id      BIGINT NOT NULL REFERENCES execution_campaigns(id) ON DELETE CASCADE,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL,
    strategy_version INTEGER NOT NULL DEFAULT 0,
    tool_id          TEXT NOT NULL DEFAULT '',
    operation        TEXT NOT NULL DEFAULT '',
    run_id           BIGINT REFERENCES tool_runs(id) ON DELETE SET NULL,
    outcome          TEXT NOT NULL DEFAULT '',
    reason           TEXT NOT NULL DEFAULT '',
    detail           JSONB,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_execution_events_campaign
    ON execution_events (campaign_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_execution_events_task
    ON execution_events (task_id, id DESC);

CREATE TABLE IF NOT EXISTS execution_checkpoints (
    id               BIGSERIAL PRIMARY KEY,
    campaign_id      BIGINT NOT NULL REFERENCES execution_campaigns(id) ON DELETE CASCADE,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    state            TEXT NOT NULL,
    strategy_version INTEGER NOT NULL DEFAULT 0,
    usage            JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_decision    JSONB,
    last_event_id    BIGINT NOT NULL DEFAULT 0,
    note             TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_execution_checkpoints_campaign
    ON execution_checkpoints (campaign_id, id DESC);

-- Campaign-dispatched runs keep using tool_runs and the existing admission,
-- dedup and cancellation rules. Only the provenance value is widened; all
-- existing rows remain valid.
ALTER TABLE tool_runs DROP CONSTRAINT IF EXISTS tool_runs_source_check;
ALTER TABLE tool_runs ADD CONSTRAINT tool_runs_source_check
    CHECK (source IN ('dashboard','agent','system','campaign'));
