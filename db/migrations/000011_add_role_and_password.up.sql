-- Add role and password_hash to users table
-- role: 'user' (phone-based DID), 'issuer' (org credential issuer), 'verifier' (org verifier)
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS role          VARCHAR(20) NOT NULL DEFAULT 'user',
    ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255),
    ADD COLUMN IF NOT EXISTS org_name      VARCHAR(255),
    ADD COLUMN IF NOT EXISTS org_did       VARCHAR(255) UNIQUE,
    ADD COLUMN IF NOT EXISTS org_type      VARCHAR(100);

CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_org_did ON users(org_did) WHERE org_did IS NOT NULL;
