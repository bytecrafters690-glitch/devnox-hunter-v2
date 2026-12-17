-- Step 13: policies table for policy ingestion + guard.
CREATE TABLE IF NOT EXISTS policies (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_text TEXT NOT NULL,
    scope JSONB NOT NULL DEFAULT '[]',
    out_of_scope JSONB NOT NULL DEFAULT '[]',
    rate_limit TEXT,
    prohibited JSONB NOT NULL DEFAULT '[]',
    reward_map JSONB NOT NULL DEFAULT '{}',
    guard_recs JSONB NOT NULL DEFAULT '[]',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_policies_task ON policies(task_id);
