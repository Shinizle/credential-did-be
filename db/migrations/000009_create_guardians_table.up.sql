CREATE TABLE IF NOT EXISTS guardians (
    id                   UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id              UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guardian_identifier  TEXT NOT NULL,
    guardian_name        VARCHAR(255),
    status               VARCHAR(20) NOT NULL DEFAULT 'pending',
    added_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_guardians_user_id ON guardians(user_id);
