-- SMTP settings (encrypted at rest), password reset tokens, and email alert preferences.

CREATE TABLE IF NOT EXISTS smtp_settings (
    id                     TEXT PRIMARY KEY,
    enabled                BOOLEAN NOT NULL DEFAULT FALSE,
    host                   TEXT NOT NULL DEFAULT '',
    port                   INT NOT NULL DEFAULT 587,
    username               TEXT NOT NULL DEFAULT '',
    encrypted_password     BYTEA,
    password_nonce         BYTEA,
    from_email             TEXT NOT NULL DEFAULT '',
    from_name              TEXT NOT NULL DEFAULT 'Baoan',
    tls_mode               TEXT NOT NULL DEFAULT 'starttls',
    skip_tls_verify        BOOLEAN NOT NULL DEFAULT FALSE,
    alert_radar_findings   BOOLEAN NOT NULL DEFAULT TRUE,
    alert_sync_failures    BOOLEAN NOT NULL DEFAULT TRUE,
    alert_extra_recipients TEXT NOT NULL DEFAULT '',
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user ON password_reset_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires ON password_reset_tokens(expires_at);
