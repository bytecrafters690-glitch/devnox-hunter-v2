-- Advanced toolchain (fourteen additional tools/modules). Two additive tables:
--   tool_modules: the operator's enable/config state per tool. A missing row means
--                 "enabled with the registry defaults", so an old database gains
--                 the feature without a destructive write.
--   tool_runs:    durable execution history (who, when, status, safe structured
--                 result). Request bodies and credentials are never stored; run
--                 text is bounded and redacted by the runner.
-- Existing tables, rows, keys and volumes are untouched.

CREATE TABLE IF NOT EXISTS tool_modules (
    tool_id    TEXT PRIMARY KEY,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    config     JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id           BIGSERIAL PRIMARY KEY,
    tool_id      TEXT NOT NULL,
    operation    TEXT NOT NULL,
    task_id      BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    source       TEXT NOT NULL DEFAULT 'dashboard'
                 CHECK (source IN ('dashboard','agent','system')),
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued','running','completed','failed','cancelled','rejected')),
    target       TEXT NOT NULL DEFAULT '',
    parser       TEXT NOT NULL DEFAULT '',
    command      JSONB,
    dedup_key    TEXT NOT NULL DEFAULT '',
    summary      JSONB,
    observations JSONB,
    stdout       TEXT NOT NULL DEFAULT '',
    stderr       TEXT NOT NULL DEFAULT '',
    exit_code    INTEGER,
    duration_ms  BIGINT NOT NULL DEFAULT 0,
    note         TEXT NOT NULL DEFAULT '',
    error        TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

-- One active run per (task, tool, operation, dedup key). COALESCE keeps global
-- (task-less) runs in the same rule: a second click while the first dispatch is
-- queued/running returns the existing row instead of repeating the work.
CREATE UNIQUE INDEX IF NOT EXISTS uq_tool_runs_active
    ON tool_runs (COALESCE(task_id, 0), tool_id, operation, dedup_key)
    WHERE status IN ('queued','running') AND dedup_key <> '';

CREATE INDEX IF NOT EXISTS idx_tool_runs_task ON tool_runs (task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_tool_runs_tool ON tool_runs (tool_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_tool_runs_status ON tool_runs (status, created_at DESC);

-- Seed every registered tool as enabled. ON CONFLICT keeps an operator's
-- existing choice intact when this migration is replayed on a newer image.
INSERT INTO tool_modules (tool_id, enabled) VALUES
    ('nuclei_templates', TRUE),
    ('osv_scanner', TRUE),
    ('seclists', TRUE),
    ('kiterunner', TRUE),
    ('jwt_tool', TRUE),
    ('testssl', TRUE),
    ('masscan', TRUE),
    ('hydra', TRUE),
    ('ghidra', TRUE),
    ('metasploit', TRUE),
    ('routersploit', TRUE),
    ('sliver', TRUE),
    ('empire', TRUE),
    ('starkiller', TRUE)
ON CONFLICT (tool_id) DO NOTHING;
