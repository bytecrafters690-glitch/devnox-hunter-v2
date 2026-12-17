-- Step 14: vuln_coverage — per-endpoint × vuln-class coverage state for the scheduler.
CREATE TABLE IF NOT EXISTS vuln_coverage (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',   -- pending | tested | hit | miss | exhausted | skipped
    attempts INTEGER NOT NULL DEFAULT 0,
    last_result TEXT,
    priority INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    UNIQUE(task_id, asset_id, vuln_class)
);

CREATE INDEX idx_vuln_coverage_task ON vuln_coverage(task_id);
CREATE INDEX idx_vuln_coverage_state ON vuln_coverage(task_id, state);
CREATE INDEX idx_vuln_coverage_priority ON vuln_coverage(task_id, priority DESC);
