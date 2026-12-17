-- Milestone D: continuous detection validation. Additive tables only.
--
-- A connector row describes a telemetry integration the operator configured.
-- enabled=false or no row means the integration is unavailable; a run against an
-- unavailable integration is recorded as integration_unavailable, never as a
-- failed detection. config stores only non-secret settings (endpoint labels,
-- index names); credentials belong in the existing secret storage.

CREATE TABLE IF NOT EXISTS detection_connectors (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL CHECK (kind IN
                 ('siem','edr','xdr','ids_ips','waf','firewall','endpoint_log','app_audit','auth_log','file_import')),
    enabled      BOOLEAN NOT NULL DEFAULT false,
    capabilities JSONB NOT NULL DEFAULT '[]',
    config       JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS detection_runs (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    scenario_id     TEXT NOT NULL,
    technique       TEXT NOT NULL DEFAULT '',
    connector_id    BIGINT REFERENCES detection_connectors(id) ON DELETE SET NULL,
    connector_name  TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL CHECK (status IN
                    ('detected','partially_detected','not_detected','telemetry_missing',
                     'integration_unavailable','inconclusive')),
    activity_run_id BIGINT REFERENCES tool_runs(id) ON DELETE SET NULL,
    activity_ref    TEXT NOT NULL DEFAULT '',
    expected        JSONB NOT NULL DEFAULT '[]',
    observed        JSONB NOT NULL DEFAULT '[]',
    missing         JSONB NOT NULL DEFAULT '[]',
    evidence        JSONB NOT NULL DEFAULT '{}',
    latency_ms      BIGINT,
    confidence      DOUBLE PRECISION NOT NULL DEFAULT 0,
    reason          TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_detection_runs_task ON detection_runs (task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_detection_runs_status ON detection_runs (task_id, status);
CREATE INDEX IF NOT EXISTS idx_detection_runs_scenario ON detection_runs (task_id, scenario_id, id DESC);
