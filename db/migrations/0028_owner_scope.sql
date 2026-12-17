-- 0028_owner_scope.sql
-- Phase B (per-user data isolation): companies are the ownership anchor for
-- assets, so they carry an owner. NULL = the legacy administrator's shared
-- companies. Company names are unique per owner instead of globally, so two
-- members may each register their own "ACME".
--
-- task_archives stores the owner at archive time: the live tasks row is removed
-- by archiving, so the owner cannot be derived from it afterwards.

ALTER TABLE companies ADD COLUMN IF NOT EXISTS owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE companies DROP CONSTRAINT IF EXISTS companies_nkey_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_companies_owner_nkey ON companies (COALESCE(owner_user_id, 0), nkey);
CREATE INDEX IF NOT EXISTS idx_companies_owner ON companies(owner_user_id) WHERE owner_user_id IS NOT NULL;

ALTER TABLE task_archives ADD COLUMN IF NOT EXISTS owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
UPDATE task_archives a
SET owner_user_id = t.owner_user_id
FROM tasks t
WHERE a.task_id = t.id AND a.owner_user_id IS NULL AND t.owner_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_task_archives_owner ON task_archives(owner_user_id) WHERE owner_user_id IS NOT NULL;
