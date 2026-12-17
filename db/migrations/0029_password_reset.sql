-- 0029_password_reset.sql
-- Email-based password recovery. Members register with an email address so a
-- forgotten password can be reset through a single-use, time-limited link.
-- The legacy administrator row (id 1) authenticates with the global settings
-- password and carries no email here.
--
-- Tokens are stored only as a SHA-256 hash: a database read cannot reconstruct
-- a usable link. A token is consumed by a single UPDATE so two concurrent
-- submissions cannot both succeed.

ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON users (lower(email)) WHERE email <> '';

CREATE TABLE IF NOT EXISTS password_resets (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    requested_ip TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);
