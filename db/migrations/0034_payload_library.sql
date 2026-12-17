-- Payload authoring loop (Step 8). Payloads are data rows, never inline
-- strings: the agent selects by (class, tech, param_type), may author new rows
-- (source='authored', confidence starts 0.3), and outcomes promote/decay
-- confidence via hit_count/miss_count. Global library — not per-task.
CREATE TABLE IF NOT EXISTS payload_library (
    id             BIGSERIAL PRIMARY KEY,
    class          TEXT NOT NULL,
    tech           TEXT[] NOT NULL DEFAULT '{}',
    param_type     TEXT[] NOT NULL DEFAULT '{}',
    payload        TEXT NOT NULL,
    encoding       TEXT NOT NULL DEFAULT 'raw',
    requires       TEXT[] NOT NULL DEFAULT '{}',
    mutates        BOOLEAN NOT NULL DEFAULT false,
    oob            BOOLEAN NOT NULL DEFAULT false,
    verify_hint    TEXT NOT NULL DEFAULT '',
    expected_signal TEXT NOT NULL DEFAULT '',
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0.3,
    author         TEXT NOT NULL DEFAULT '',
    source         TEXT NOT NULL DEFAULT 'seed'
                   CHECK (source IN ('seed','authored')),
    hit_count      INTEGER NOT NULL DEFAULT 0,
    miss_count     INTEGER NOT NULL DEFAULT 0,
    task_id        BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_payload_library_class ON payload_library (class);
CREATE INDEX IF NOT EXISTS idx_payload_library_source ON payload_library (source);
