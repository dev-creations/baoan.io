-- Dedicated Zero-Secret-Read MCP personal access tokens (bn_mcp_...).
-- Tokens inherit their owning user's live RBAC roles, bounded by explicit
-- opt-in scopes, an optional project allowlist, and an optional host allowlist.

CREATE TABLE IF NOT EXISTS mcp_tokens (
    id            UUID PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    token_prefix  TEXT NOT NULL,
    token_hash    TEXT NOT NULL UNIQUE,
    scopes        JSONB NOT NULL DEFAULT '["read"]'::jsonb,
    project_ids   JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mcp_tokens_user ON mcp_tokens(user_id, created_at DESC);
