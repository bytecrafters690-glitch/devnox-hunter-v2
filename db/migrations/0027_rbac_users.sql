-- 0027_rbac_users.sql
-- RBAC: local user accounts with admin approval, per-user LLM profiles, and
-- task/conversation ownership. The legacy ARTEX administrator keeps logging in
-- with the global settings password (users.password_hash stays empty for it);
-- row id=1 represents that account for ownership, audit and token identity.

CREATE TABLE IF NOT EXISTS users (
    id                    BIGSERIAL PRIMARY KEY,
    username              TEXT NOT NULL,
    display_name          TEXT NOT NULL DEFAULT '',
    password_hash         TEXT NOT NULL DEFAULT '',
    role                  TEXT NOT NULL DEFAULT 'member',
    status                TEXT NOT NULL DEFAULT 'pending',
    token_version         BIGINT NOT NULL DEFAULT 1,
    active_llm_profile_id BIGINT,
    note                  TEXT NOT NULL DEFAULT '',
    approved_at           TIMESTAMPTZ,
    approved_by           TEXT NOT NULL DEFAULT '',
    last_login_at         TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin','member'));
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_status_check;
ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('pending','active','disabled'));
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_lower ON users (lower(username));

DROP TRIGGER IF EXISTS trg_users_upd ON users;
CREATE TRIGGER trg_users_upd BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Legacy administrator row. ON CONFLICT keeps any pre-existing id=1 untouched.
INSERT INTO users (id, username, display_name, role, status, token_version, note)
VALUES (1, 'ARTEX', 'DEVNOX HUNTER', 'admin', 'active', 1, 'legacy administrator (global settings password)')
ON CONFLICT (id) DO NOTHING;
SELECT setval(pg_get_serial_sequence('users','id'), GREATEST((SELECT COALESCE(MAX(id),1) FROM users), 1));

-- Per-user LLM profiles. NULL user_id = the shared/global profiles the admin
-- manages; any other row belongs to exactly one user and is invisible to others.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS user_id BIGINT REFERENCES users(id) ON DELETE CASCADE;
-- The original table declared name UNIQUE globally and a single global default.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_name_key;
DROP INDEX IF EXISTS uq_llm_one_default;
CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_owner_name ON llm_profiles (COALESCE(user_id, 0), name);
CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_owner_one_default ON llm_profiles (COALESCE(user_id, 0)) WHERE is_default;

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_active_llm_profile_fk;
ALTER TABLE users ADD CONSTRAINT users_active_llm_profile_fk
    FOREIGN KEY (active_llm_profile_id) REFERENCES llm_profiles(id) ON DELETE SET NULL;

-- Ownership of tasks and chat conversations. NULL = created by the legacy
-- administrator (shared/global rows). Members only reach rows they own.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_owner ON tasks(owner_user_id) WHERE owner_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_owner ON conversations(owner_user_id) WHERE owner_user_id IS NOT NULL;
