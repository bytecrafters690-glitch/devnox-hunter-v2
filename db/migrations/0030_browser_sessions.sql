-- Durable state for the server-owned Playwright browser runtime. Browser
-- observations are not findings and do not set finding verification status.

CREATE TABLE IF NOT EXISTS browser_sessions (
    id            UUID PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    owner_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url    TEXT NOT NULL,
    mode          TEXT NOT NULL CHECK (mode IN ('headless', 'visible')),
    status        TEXT NOT NULL CHECK (status IN ('starting', 'running', 'completed', 'failed', 'cancelled', 'interrupted')),
    phase         TEXT NOT NULL DEFAULT '',
    current_url   TEXT NOT NULL DEFAULT '',
    current_title TEXT NOT NULL DEFAULT '',
    config        JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary       JSONB NOT NULL DEFAULT '{}'::jsonb,
    error         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_browser_sessions_active_task
    ON browser_sessions(task_id) WHERE status IN ('starting', 'running');
CREATE INDEX IF NOT EXISTS idx_browser_sessions_owner_created
    ON browser_sessions(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_browser_sessions_task_created
    ON browser_sessions(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS browser_events (
    id         BIGSERIAL PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES browser_sessions(id) ON DELETE CASCADE,
    seq        BIGINT NOT NULL,
    type       TEXT NOT NULL,
    level      TEXT NOT NULL DEFAULT 'info',
    phase      TEXT NOT NULL DEFAULT '',
    data       JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_browser_events_session_seq
    ON browser_events(session_id, seq);
