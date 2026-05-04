DROP INDEX IF EXISTS idx_users_org_did;
DROP INDEX IF EXISTS idx_users_role;
ALTER TABLE users
    DROP COLUMN IF EXISTS org_type,
    DROP COLUMN IF EXISTS org_did,
    DROP COLUMN IF EXISTS org_name,
    DROP COLUMN IF EXISTS password_hash,
    DROP COLUMN IF EXISTS role;
