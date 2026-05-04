DROP INDEX IF EXISTS idx_users_email_verification_token;
DROP INDEX IF EXISTS idx_users_did;

ALTER TABLE users
    DROP COLUMN IF EXISTS email_verification_expires_at,
    DROP COLUMN IF EXISTS email_verification_token,
    DROP COLUMN IF EXISTS email_verified,
    DROP COLUMN IF EXISTS did_document,
    DROP COLUMN IF EXISTS did,
    DROP COLUMN IF EXISTS pin_hash;
