-- Credential schemas (stored in MongoDB, but track metadata in PG)
CREATE TABLE IF NOT EXISTS credential_schemas (
    id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    issuer_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         VARCHAR(255) NOT NULL,
    schema_id    VARCHAR(255) NOT NULL UNIQUE,
    description  TEXT,
    fields       JSONB NOT NULL DEFAULT '[]',
    is_active    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_schemas_issuer_id ON credential_schemas(issuer_id);

-- Issued credentials (off-chain, stored in PG)
CREATE TABLE IF NOT EXISTS issued_credentials (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    issuer_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_did     TEXT NOT NULL,
    schema_id       UUID REFERENCES credential_schemas(id),
    credential_type VARCHAR(100) NOT NULL,
    claims          JSONB NOT NULL DEFAULT '{}',
    proof           JSONB,
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    revoke_reason   TEXT,
    tx_hash         VARCHAR(255),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_issued_creds_issuer_id ON issued_credentials(issuer_id);
CREATE INDEX IF NOT EXISTS idx_issued_creds_subject_did ON issued_credentials(subject_did);
CREATE INDEX IF NOT EXISTS idx_issued_creds_status ON issued_credentials(status);

-- Batch issuance jobs
CREATE TABLE IF NOT EXISTS batch_jobs (
    id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    issuer_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    schema_id    UUID REFERENCES credential_schemas(id),
    total_count  INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    fail_count   INTEGER NOT NULL DEFAULT 0,
    status       VARCHAR(20) NOT NULL DEFAULT 'pending',
    error_log    TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_batch_jobs_issuer_id ON batch_jobs(issuer_id);

-- Pending verification requests (from user app)
CREATE TABLE IF NOT EXISTS pending_requests (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    issuer_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_did     TEXT NOT NULL,
    subject_name    VARCHAR(255),
    credential_type VARCHAR(100) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'pending',
    notes           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_pending_requests_issuer_id ON pending_requests(issuer_id);

-- Audit log
CREATE TABLE IF NOT EXISTS audit_logs (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    issuer_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type  VARCHAR(50) NOT NULL,
    subject_did TEXT,
    schema_name VARCHAR(255),
    operator    VARCHAR(255),
    tx_hash     VARCHAR(255),
    block_num   BIGINT,
    metadata    JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_issuer_id ON audit_logs(issuer_id);
