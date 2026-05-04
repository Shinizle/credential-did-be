-- Add registration fields to users table
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS pin_hash        VARCHAR(255),
    ADD COLUMN IF NOT EXISTS did             VARCHAR(255) UNIQUE,
    ADD COLUMN IF NOT EXISTS did_document    JSONB,
    ADD COLUMN IF NOT EXISTS email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS email_verification_token  VARCHAR(255) UNIQUE,
    ADD COLUMN IF NOT EXISTS email_verification_expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_users_did ON users(did) WHERE did IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_users_email_verification_token
    ON users(email_verification_token) WHERE email_verification_token IS NOT NULL;
