-- Sliding-window idle renewal with hard lifetime caps for Agent Vault sessions and MCP tokens.

ALTER TABLE agent_sessions
    ADD COLUMN IF NOT EXISTS ttl_minutes INT NOT NULL DEFAULT 60,
    ADD COLUMN IF NOT EXISTS sliding_window BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS max_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

UPDATE agent_sessions
SET max_expires_at = expires_at
WHERE max_expires_at IS NULL;

ALTER TABLE mcp_tokens
    ADD COLUMN IF NOT EXISTS ttl_days INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sliding_window BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS max_expires_at TIMESTAMPTZ;

UPDATE mcp_tokens
SET max_expires_at = expires_at
WHERE expires_at IS NOT NULL AND max_expires_at IS NULL;
