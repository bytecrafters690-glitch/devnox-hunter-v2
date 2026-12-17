-- Step 16: postmortem_runs — audit of learner passes (eval-gated merges).
CREATE TABLE IF NOT EXISTS postmortem_runs (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    eval_run_id BIGINT REFERENCES eval_runs(id) ON DELETE SET NULL,
    status TEXT NOT NULL,               -- merged | blocked_regression | no_findings | error
    eval_passed INTEGER NOT NULL DEFAULT 0,
    eval_failed INTEGER NOT NULL DEFAULT 0,
    lessons_written INTEGER NOT NULL DEFAULT 0,
    payloads_added INTEGER NOT NULL DEFAULT 0,
    checks_added INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_postmortem_runs_task ON postmortem_runs(task_id);
