-- Multi-provider SSO (Google, GitHub, GitLab, Custom OIDC) & per-user linked identities.

CREATE TABLE IF NOT EXISTS user_identities (
    id                UUID PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider          TEXT NOT NULL, -- google | github | gitlab | oidc
    provider_subject  TEXT NOT NULL,
    provider_email    TEXT NOT NULL DEFAULT '',
    provider_username TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, provider_subject),
    UNIQUE (user_id, provider)
);
CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities(user_id);

-- Backfill legacy single-OIDC bindings from users.oidc_sub into user_identities.
INSERT INTO user_identities(id, user_id, provider, provider_subject, provider_email)
SELECT gen_random_uuid(), id, 'oidc', oidc_sub, email
FROM users
WHERE oidc_sub IS NOT NULL AND oidc_sub <> ''
ON CONFLICT DO NOTHING;

-- Organization-level SSO provider configurations managed by owners (secrets AES-256-GCM encrypted with master key).
CREATE TABLE IF NOT EXISTS sso_providers (
    provider                TEXT PRIMARY KEY, -- google | github | gitlab | oidc
    enabled                 BOOLEAN NOT NULL DEFAULT FALSE,
    display_name            TEXT NOT NULL DEFAULT '',
    issuer_url              TEXT NOT NULL DEFAULT '',
    client_id               TEXT NOT NULL DEFAULT '',
    encrypted_client_secret BYTEA,
    secret_nonce            BYTEA,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
