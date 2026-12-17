-- Step 15: replay_fixtures + eval_runs for the eval harness.
CREATE TABLE IF NOT EXISTS replay_fixtures (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,               -- request_response | probe_case | diff_case
    name TEXT NOT NULL,
    request JSONB NOT NULL,           -- method, url, headers, body
    response JSONB,                   -- status, headers, body (nullable for request-only)
    expected JSONB,                   -- expected outcome/assertion
    corpus_version TEXT NOT NULL DEFAULT 'v1',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_replay_fixtures_task ON replay_fixtures(task_id);
CREATE INDEX idx_replay_fixtures_kind ON replay_fixtures(kind);

CREATE TABLE IF NOT EXISTS eval_runs (
    id BIGSERIAL PRIMARY KEY,
    corpus_version TEXT NOT NULL,
    model TEXT,
    prompt_version TEXT,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 0,
    results JSONB NOT NULL DEFAULT '[]',
    started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMP WITH TIME ZONE
);
