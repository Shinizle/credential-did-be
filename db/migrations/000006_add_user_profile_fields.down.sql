DROP INDEX IF EXISTS idx_users_phone_profile;
ALTER TABLE users
    DROP COLUMN IF EXISTS storage_provider,
    DROP COLUMN IF EXISTS hara_token_balance,
    DROP COLUMN IF EXISTS identity_score,
    DROP COLUMN IF EXISTS nik,
    DROP COLUMN IF EXISTS phone,
    DROP COLUMN IF EXISTS full_name;
