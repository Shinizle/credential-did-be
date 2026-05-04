CREATE TABLE IF NOT EXISTS aliases (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    alias_did       TEXT NOT NULL UNIQUE,
    context_label   VARCHAR(100) NOT NULL,
    disclosed_vc_ids UUID[] NOT NULL DEFAULT '{}',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_aliases_user_id ON aliases(user_id);
