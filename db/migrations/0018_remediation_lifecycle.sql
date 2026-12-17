-- Milestone D: remediation lifecycle. Additive tables only.
--
-- remediation_records holds one record per finding with the current lifecycle
-- state. remediation_verifications is append-only: each row preserves the
-- before/after verification comparison that moved the state. An operator's
-- "applied" mark never resolves a finding; only a recorded comparison can.

CREATE TABLE IF NOT EXISTS remediation_records (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    state           TEXT NOT NULL CHECK (state IN
                    ('open','recommended','approved','in_progress','applied','verification_pending',
                     'resolved','partially_resolved','reopened','risk_accepted','unable_to_verify')),
    owner           TEXT NOT NULL DEFAULT '',
    recommendation  JSONB NOT NULL DEFAULT '{}',
    applied_at      TIMESTAMPTZ,
    resolved_at     TIMESTAMPTZ,
    risk_accepted_reason TEXT NOT NULL DEFAULT '',
    updated_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id)
);
CREATE INDEX IF NOT EXISTS idx_remediation_records_task ON remediation_records (task_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_remediation_records_state ON remediation_records (task_id, state);

CREATE TABLE IF NOT EXISTS remediation_verifications (
    id                     BIGSERIAL PRIMARY KEY,
    record_id              BIGINT NOT NULL REFERENCES remediation_records(id) ON DELETE CASCADE,
    task_id                BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id             BIGINT NOT NULL,
    before_verification_id BIGINT REFERENCES finding_verifications(id) ON DELETE SET NULL,
    after_verification_id  BIGINT REFERENCES finding_verifications(id) ON DELETE SET NULL,
    outcome                TEXT NOT NULL CHECK (outcome IN
                           ('fully_fixed','partially_reduced','not_fixed','regression','unverifiable')),
    comparison             JSONB NOT NULL DEFAULT '{}',
    reason                 TEXT NOT NULL DEFAULT '',
    created_by             TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_remediation_verifications_record ON remediation_verifications (record_id, id DESC);
