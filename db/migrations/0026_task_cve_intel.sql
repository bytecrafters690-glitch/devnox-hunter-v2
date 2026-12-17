-- Snapshot of the automated CVE matching per task. It is rewritten in the
-- background after findings are recorded, so opening the Matches tab does not
-- recompute NVD CPE evaluation every time. Read-only reference data.
CREATE TABLE IF NOT EXISTS task_cve_intel_snapshots (
    task_id      BIGINT PRIMARY KEY,
    generated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    count        INTEGER NOT NULL DEFAULT 0,
    affected     INTEGER NOT NULL DEFAULT 0,
    payload      JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS task_cve_intel_snapshots_generated ON task_cve_intel_snapshots (generated_at DESC);
