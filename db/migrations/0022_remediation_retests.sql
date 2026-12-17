-- Milestone D.1: durable remediation retest jobs. Additive table only.
--
-- One row is one scheduled independent verification of a remediation. The row
-- is the scheduler's source of truth: a restarted process claims the same rows,
-- a lease prevents double execution, and the sealed plan carries the request
-- pair (which may hold credentials) needed to reproduce the check. Jobs are
-- never "fixed" by their own bookkeeping: resolution stays in
-- remediation_verifications and is written only from a completed comparison.

CREATE TABLE IF NOT EXISTS remediation_retests (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    record_id       BIGINT REFERENCES remediation_records(id) ON DELETE SET NULL,
    dedupe_key      TEXT NOT NULL DEFAULT '',
    schedule_kind   TEXT NOT NULL CHECK (schedule_kind IN
                    ('immediate','delayed','scheduled','recurring','manual')),
    state           TEXT NOT NULL CHECK (state IN
                    ('scheduled','ready','running','awaiting_approval','completed',
                     'cancelled','expired','failed','blocked')),
    plan            JSONB NOT NULL DEFAULT '{}',
    attempt         INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 3,
    interval_seconds INTEGER NOT NULL DEFAULT 0,
    next_run_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_attempt_at TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ,
    lease_until     TIMESTAMPTZ,
    lease_owner     TEXT NOT NULL DEFAULT '',
    last_outcome    TEXT NOT NULL DEFAULT '',
    last_reason     TEXT NOT NULL DEFAULT '',
    last_verification_id BIGINT REFERENCES finding_verifications(id) ON DELETE SET NULL,
    last_error      TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The worker scans only runnable rows, so the hot index is partial.
CREATE INDEX IF NOT EXISTS idx_remediation_retests_due
    ON remediation_retests (next_run_at)
    WHERE state IN ('scheduled','ready');
CREATE INDEX IF NOT EXISTS idx_remediation_retests_task
    ON remediation_retests (task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_remediation_retests_finding
    ON remediation_retests (finding_id, created_at DESC);

-- Two active jobs for the same dedupe key cannot coexist (terminal states are
-- excluded, so history is preserved and a later job may reuse the key).
CREATE UNIQUE INDEX IF NOT EXISTS uq_remediation_retests_active
    ON remediation_retests (finding_id, dedupe_key)
    WHERE state IN ('scheduled','ready','running','awaiting_approval');
