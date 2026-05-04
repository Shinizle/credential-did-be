CREATE TYPE otp_channel AS ENUM ('email', 'phone');
CREATE TYPE otp_purpose AS ENUM ('login', 'register');

CREATE TABLE IF NOT EXISTS otp_codes (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    identifier  VARCHAR(255) NOT NULL,
    channel     otp_channel NOT NULL,
    purpose     otp_purpose NOT NULL,
    code        VARCHAR(6) NOT NULL,
    is_used     BOOLEAN NOT NULL DEFAULT FALSE,
    attempts    INT NOT NULL DEFAULT 0,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_otp_identifier ON otp_codes(identifier);
CREATE INDEX IF NOT EXISTS idx_otp_expires_at ON otp_codes(expires_at);
