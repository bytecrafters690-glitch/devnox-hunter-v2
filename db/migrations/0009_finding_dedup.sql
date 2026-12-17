-- Idempotent finding admission: a deterministic identity for a finding, so the
-- agent's report_finding path (and dependency scanners) return the existing row
-- instead of appending a second copy of the same issue. Computed in Go from
-- task + normalized vuln class/name + sorted affected asset ids; NULL for rows
-- that were admitted without dedup (all pre-existing rows, API-created rows).
-- The partial unique index enforces it for concurrent writers too.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dedup_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_dedup_key ON findings (dedup_key) WHERE dedup_key IS NOT NULL;
