-- Milestone D.1 stage 4: real read-only detection connectors. Additive only.
--
-- credentials is the sealed AES-256-GCM envelope of the operator's SIEM
-- credential (db/secrets.go AAD "detection_connectors.credentials"). It is
-- never selected by the list/get API. Health columns record the last explicit
-- probe; a null health timestamp means "never probed", not "healthy".
--
-- detection_runs gains the scenario contract version, indicator hits and the
-- read-only query accounting. The status vocabulary gains blocked (the query
-- was refused before telemetry was read) and failed (the query could not
-- complete). Both stay out of the detection-rate basis: neither says anything
-- about the control.

ALTER TABLE detection_connectors ADD COLUMN IF NOT EXISTS credentials JSONB NOT NULL DEFAULT '{}';
ALTER TABLE detection_connectors ADD COLUMN IF NOT EXISTS last_health_at TIMESTAMPTZ;
ALTER TABLE detection_connectors ADD COLUMN IF NOT EXISTS last_health_ok BOOLEAN;
ALTER TABLE detection_connectors ADD COLUMN IF NOT EXISTS last_health_error TEXT NOT NULL DEFAULT '';

ALTER TABLE detection_runs ADD COLUMN IF NOT EXISTS scenario_version TEXT NOT NULL DEFAULT '';
ALTER TABLE detection_runs ADD COLUMN IF NOT EXISTS indicator_hits JSONB NOT NULL DEFAULT '[]';
ALTER TABLE detection_runs ADD COLUMN IF NOT EXISTS query_pages INTEGER NOT NULL DEFAULT 0;
ALTER TABLE detection_runs ADD COLUMN IF NOT EXISTS query_requests INTEGER NOT NULL DEFAULT 0;
ALTER TABLE detection_runs ADD COLUMN IF NOT EXISTS truncated BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE detection_runs DROP CONSTRAINT IF EXISTS detection_runs_status_check;
ALTER TABLE detection_runs ADD CONSTRAINT detection_runs_status_check CHECK (status IN
    ('detected','partially_detected','not_detected','telemetry_missing',
     'integration_unavailable','blocked','failed','inconclusive'));

-- One row per read-only connector query, kept even when the verdict is
-- blocked/failed, so the operator can audit every outbound request.
CREATE TABLE IF NOT EXISTS detection_queries (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    connector_id     BIGINT REFERENCES detection_connectors(id) ON DELETE SET NULL,
    connector_name   TEXT NOT NULL DEFAULT '',
    scenario_id      TEXT NOT NULL DEFAULT '',
    scenario_version TEXT NOT NULL DEFAULT '',
    window_start     TIMESTAMPTZ,
    window_end       TIMESTAMPTZ,
    state            TEXT NOT NULL CHECK (state IN ('completed','blocked','failed')),
    pages            INTEGER NOT NULL DEFAULT 0,
    requests         INTEGER NOT NULL DEFAULT 0,
    events           INTEGER NOT NULL DEFAULT 0,
    truncated        BOOLEAN NOT NULL DEFAULT false,
    duration_ms      BIGINT NOT NULL DEFAULT 0,
    error            TEXT NOT NULL DEFAULT '',
    created_by       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_detection_queries_task ON detection_queries (task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_detection_queries_connector ON detection_queries (connector_name, id DESC);
