-- Step 12: chains table for completed vulnerability chains.
CREATE TABLE IF NOT EXISTS chains (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_a BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    finding_b BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    rule_id BIGINT NOT NULL REFERENCES chain_rules(id) ON DELETE CASCADE,
    impact TEXT NOT NULL,
    executed BOOLEAN NOT NULL DEFAULT FALSE,
    result TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_chains_task ON chains(task_id);
CREATE INDEX idx_chains_finding_a ON chains(finding_a);
CREATE INDEX idx_chains_finding_b ON chains(finding_b);
CREATE INDEX idx_chains_executed ON chains(executed);
