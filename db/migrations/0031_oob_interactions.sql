-- OOB (out-of-band) interaction collection. Payloads carrying an attribution
-- token ({{token}} in verify_finding / future blind-injection tools) make the
-- target call back to the platform's collection endpoint; each callback lands
-- here keyed by the token so the waiting verifier can be woken deterministically.
--
-- task_id is bound lazily: the sink sees only the token (it is hit by the
-- target, not by an authenticated operator), so the row is written with
-- task_id NULL and the verifying ToolSet binds it once the token matches.

CREATE TABLE IF NOT EXISTS oob_interactions (
    id          BIGSERIAL PRIMARY KEY,
    token       TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'http',
    source      TEXT NOT NULL DEFAULT '',
    detail      JSONB NOT NULL DEFAULT '{}',
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_oob_interactions_token ON oob_interactions (token, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_oob_interactions_received ON oob_interactions (received_at);
