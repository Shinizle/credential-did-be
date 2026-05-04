-- Verification policies
CREATE TABLE IF NOT EXISTS verification_policies (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    verifier_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    required_creds  JSONB NOT NULL DEFAULT '[]',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    is_default      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_policies_verifier_id ON verification_policies(verifier_id);

-- Trusted issuers registry
CREATE TABLE IF NOT EXISTS trusted_issuers (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    verifier_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_name        VARCHAR(255) NOT NULL,
    issuer_did      TEXT NOT NULL,
    credential_types TEXT[] NOT NULL DEFAULT '{}',
    trust_level     VARCHAR(50) NOT NULL DEFAULT 'accredited',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_trusted_issuers_verifier_id ON trusted_issuers(verifier_id);

-- Verification history
CREATE TABLE IF NOT EXISTS verification_history (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    verifier_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    policy_id       UUID REFERENCES verification_policies(id),
    subject_did     TEXT NOT NULL,
    alias_used      VARCHAR(255),
    result          VARCHAR(20) NOT NULL,
    failure_reason  TEXT,
    proof_hash      VARCHAR(255),
    block_num       BIGINT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_verif_history_verifier_id ON verification_history(verifier_id);
CREATE INDEX IF NOT EXISTS idx_verif_history_created_at ON verification_history(created_at DESC);
