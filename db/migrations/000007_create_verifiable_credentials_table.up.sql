CREATE TABLE IF NOT EXISTS verifiable_credentials (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer_did      TEXT NOT NULL,
    issuer_name     VARCHAR(255),
    credential_type VARCHAR(100) NOT NULL,
    claims          JSONB NOT NULL DEFAULT '{}',
    proof           JSONB,
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vc_user_id ON verifiable_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_vc_status  ON verifiable_credentials(status);
