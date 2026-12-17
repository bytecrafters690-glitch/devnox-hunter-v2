-- Milestone D: evidence-backed attack paths and intelligence snapshots.
-- Additive only: new tables, no existing table, row or checksum is touched.
--
--   intel_snapshots   append-only understanding snapshots (one row per digest)
--   attack_paths      the current state of each distinct path signature
--   attack_path_events append-only history of path state changes and impact
--
-- A path is never "validated" by insertion: the pure attackgraph assessment
-- decides the state, and every confirmed edge must reference recorded evidence.

CREATE TABLE IF NOT EXISTS intel_snapshots (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    digest      TEXT NOT NULL,
    understanding JSONB NOT NULL,
    counts      JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, digest)
);
CREATE INDEX IF NOT EXISTS idx_intel_snapshots_task ON intel_snapshots (task_id, id DESC);

CREATE TABLE IF NOT EXISTS attack_paths (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    signature      TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN
                   ('hypothesized','partially_validated','validated','rejected','blocked','unknown')),
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (confidence >= 0 AND confidence <= 1),
    risk           DOUBLE PRECISION NOT NULL DEFAULT 0,
    score_breakdown JSONB NOT NULL DEFAULT '{}',
    entry          TEXT NOT NULL DEFAULT '',
    target         TEXT NOT NULL DEFAULT '',
    hops           INTEGER NOT NULL DEFAULT 0,
    findings       BIGINT[] NOT NULL DEFAULT '{}',
    steps          JSONB NOT NULL DEFAULT '[]',
    evidence       JSONB NOT NULL DEFAULT '[]',
    prerequisites  JSONB NOT NULL DEFAULT '[]',
    missing_evidence JSONB NOT NULL DEFAULT '[]',
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, signature)
);
CREATE INDEX IF NOT EXISTS idx_attack_paths_task ON attack_paths (task_id, risk DESC);
CREATE INDEX IF NOT EXISTS idx_attack_paths_state ON attack_paths (task_id, state);

CREATE TABLE IF NOT EXISTS attack_path_events (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    path_id       BIGINT REFERENCES attack_paths(id) ON DELETE CASCADE,
    signature     TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL,
    previous_state TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT '',
    detail        JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_attack_path_events_task ON attack_path_events (task_id, id DESC);
